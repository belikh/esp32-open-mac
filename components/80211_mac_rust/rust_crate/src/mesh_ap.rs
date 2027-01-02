//! Concurrent IEEE 802.11s Mesh + SoftAP L2 bridge (`OperatingMode::MeshAp`).
//!
//! Pure `#![no_std]`, zero heap allocation. Reuses `MeshNode<IO>` and `ApCore<IO>`
//! without modifying their internal state machines by intercepting `rx_to_netif`
//! through [`BridgeCaptureIo`].

#![allow(dead_code)]

use crate::ampdu::{AmpduTickEvent, BaSessionTable, TxAmpduCollector, MAX_AMPDU_FRAME_LEN};
use crate::ap::{ApClientState, ApConfig, ApCore, MAX_AP_CLIENTS};
use crate::ffi::sys;
use crate::frame::{MacHeader, FC_STYPE_ASSOC_REQ, FC_STYPE_PROBE_REQ, FC_STYPE_REASSOC_REQ, FC_TYPE_CTRL, FC_TYPE_DATA, FC_TYPE_MGMT};
use crate::mesh_node::{MeshConfig, MeshNode};
use crate::rate::PeerRateTable;
use crate::sta::BaRxScratch;
use crate::types::{
    ChannelBandwidth, KeyCipher, MacAddr, MacBackendIo, OperatingMode, OpenMacConfig,
    RxCryptoStatus, RxFrameMeta, TxFrameRequest, TxOutcome, BROADCAST_MAC, ZERO_MAC,
};

const BRIDGE_CAP_SLOTS: usize = 36;
const BRIDGE_CAP_BYTES: usize = 56 * 1024;
const BRIDGE_MAX_ETH_LEN: usize = 1536;
const AMPDU_FLUSH_AGE_US: i64 = 2_000;
/// `MeshNode::init` schedules its first beacon at `now_us + 50_000 µs`.
const MESH_INIT_BEACON_DELAY_US: i64 = 50_000;
/// Minimum 802.11 direct-RX silence (`1.0 s`) required before a unicast frame
/// arriving from the mesh with `SA == local AP client` is treated as a genuine
/// roam-out rather than a bridged/reflected frame.
const ROAM_OUT_STALE_AGE_US: u64 = 1_000_000;

/// Half of the default 100 TU (102.4 ms) beacon period so Mesh and SoftAP
/// 1 Mbps beacons alternate 51.2 ms apart rather than colliding in the same tick.
const AP_BEACON_STAGGER_US: i64 = 51_200;

#[inline]
fn is_mcast_mac(mac: &MacAddr) -> bool {
    (mac[0] & 0x01) != 0
}

#[repr(C)]
pub struct BridgeCapture {
    buf: [u8; BRIDGE_CAP_BYTES],
    offsets: [u16; BRIDGE_CAP_SLOTS],
    lens: [u16; BRIDGE_CAP_SLOTS],
    ifaces: [sys::rs_mac_interface_type_t; BRIDGE_CAP_SLOTS],
    count: usize,
    used: usize,
    dropped: u32,
}

impl BridgeCapture {
    pub const fn new() -> Self {
        Self {
            buf: [0u8; BRIDGE_CAP_BYTES],
            offsets: [0u16; BRIDGE_CAP_SLOTS],
            lens: [0u16; BRIDGE_CAP_SLOTS],
            ifaces: [sys::rs_mac_interface_type_t::MESH_1_MAC_INTERFACE_TYPE; BRIDGE_CAP_SLOTS],
            count: 0,
            used: 0,
            dropped: 0,
        }
    }

    pub fn clear(&mut self) {
        self.count = 0;
        self.used = 0;
    }

    pub fn reset(&mut self) {
        self.count = 0;
        self.used = 0;
        self.dropped = 0;
    }

    pub fn push(&mut self, iface: sys::rs_mac_interface_type_t, eth: &[u8]) -> Result<(), ()> {
        if eth.len() < 14 || eth.len() > BRIDGE_MAX_ETH_LEN {
            return Err(());
        }
        if self.count >= BRIDGE_CAP_SLOTS || self.used + eth.len() > BRIDGE_CAP_BYTES {
            self.dropped = self.dropped.saturating_add(1);
            return Err(());
        }
        let idx = self.count;
        let start = self.used;
        let end = start + eth.len();
        self.buf[start..end].copy_from_slice(eth);
        self.offsets[idx] = start as u16;
        self.lens[idx] = eth.len() as u16;
        self.ifaces[idx] = iface;
        self.count += 1;
        self.used = end;
        Ok(())
    }

    #[inline]
    pub fn count(&self) -> usize {
        self.count
    }

    #[inline]
    pub fn dropped(&self) -> u32 {
        self.dropped
    }

    #[inline]
    pub fn get(&self, idx: usize) -> Option<(sys::rs_mac_interface_type_t, &[u8])> {
        if idx >= self.count {
            return None;
        }
        let off = self.offsets[idx] as usize;
        let len = self.lens[idx] as usize;
        Some((self.ifaces[idx], &self.buf[off..off + len]))
    }
}

/// Pass-through `MacBackendIo` adapter that captures `rx_to_netif` frames into
/// a fixed buffer so `MeshApStack` can dispatch them across the L2 bridge
/// without borrow conflicts or re-entrancy.
pub struct BridgeCaptureIo<'a, IO: MacBackendIo> {
    inner: &'a mut IO,
    cap: &'a mut BridgeCapture,
}

impl<'a, IO: MacBackendIo> BridgeCaptureIo<'a, IO> {
    pub fn new(inner: &'a mut IO, cap: &'a mut BridgeCapture) -> Self {
        cap.clear();
        Self { inner, cap }
    }
}

impl<'a, IO: MacBackendIo> MacBackendIo for BridgeCaptureIo<'a, IO> {
    #[inline]
    fn now_us(&self) -> i64 {
        self.inner.now_us()
    }
    #[inline]
    fn fill_random(&mut self, out: &mut [u8]) -> Result<(), ()> {
        self.inner.fill_random(out)
    }
    #[inline]
    fn tx_80211(&mut self, req: TxFrameRequest<'_>) -> Result<(), ()> {
        self.inner.tx_80211(req)
    }
    #[inline]
    fn tx_80211_ampdu_single(&mut self, req: TxFrameRequest<'_>) -> Result<(), ()> {
        self.inner.tx_80211_ampdu_single(req)
    }
    #[inline]
    fn tx_80211_ps_poll(&mut self, req: TxFrameRequest<'_>) -> Result<(), ()> {
        self.inner.tx_80211_ps_poll(req)
    }
    #[inline]
    fn tx_ampdu_batch(
        &mut self,
        requests: &[TxFrameRequest<'_>],
        tid: u8,
        flags: u8,
        crypto_key_slot: u8,
        rate: u32,
        tx_ctx: usize,
    ) -> Result<(), ()> {
        self.inner
            .tx_ampdu_batch(requests, tid, flags, crypto_key_slot, rate, tx_ctx)
    }
    #[inline]
    fn has_queued_tx_for_ra(&self, ra: &MacAddr) -> bool {
        self.inner.has_queued_tx_for_ra(ra)
    }
    #[inline]
    fn is_peer_sleeping(&self, peer_mac: &MacAddr) -> bool {
        self.inner.is_peer_sleeping(peer_mac)
    }
    #[inline]
    fn rx_to_netif(
        &mut self,
        iface: sys::rs_mac_interface_type_t,
        eth_frame: &[u8],
    ) -> Result<(), ()> {
        self.cap.push(iface, eth_frame)
    }
    #[inline]
    fn mark_iface_up(&mut self, iface: sys::rs_mac_interface_type_t) {
        self.inner.mark_iface_up(iface)
    }
    #[inline]
    fn mark_iface_down(&mut self, iface: sys::rs_mac_interface_type_t) {
        self.inner.mark_iface_down(iface)
    }
    #[inline]
    fn change_channel_ex(&mut self, primary_channel: u8, bw: ChannelBandwidth) {
        self.inner.change_channel_ex(primary_channel, bw)
    }
    #[inline]
    fn set_operating_mode(&mut self, mode: OperatingMode) {
        self.inner.set_operating_mode(mode)
    }
    #[inline]
    fn filters_set_scanning(&mut self, hw_slot: u8, own_addr: &MacAddr) {
        self.inner.filters_set_scanning(hw_slot, own_addr)
    }
    #[inline]
    fn filters_set_client(&mut self, hw_slot: u8, own_addr: &MacAddr, bssid: &MacAddr) {
        self.inner.filters_set_client(hw_slot, own_addr, bssid)
    }
    #[inline]
    fn filters_set_ap(&mut self, hw_slot: u8, bssid: &MacAddr) {
        self.inner.filters_set_ap(hw_slot, bssid)
    }
    #[inline]
    fn filters_set_mesh(&mut self, hw_slot: u8, own_addr: &MacAddr) {
        self.inner.filters_set_mesh(hw_slot, own_addr)
    }
    #[inline]
    fn hw_crypto_set_key(
        &mut self,
        slot: u8,
        mac: &MacAddr,
        cipher: KeyCipher,
        key: &[u8; 16],
        is_pairwise: bool,
    ) -> bool {
        self.inner
            .hw_crypto_set_key(slot, mac, cipher, key, is_pairwise)
    }
    #[inline]
    fn hw_crypto_clear_key(&mut self, slot: u8) {
        self.inner.hw_crypto_clear_key(slot)
    }
    #[inline]
    fn hw_ba_rx_setup(&mut self, peer_mac: &MacAddr, tid: u8, ssn: u16, win_size: u8) -> bool {
        self.inner.hw_ba_rx_setup(peer_mac, tid, ssn, win_size)
    }
    #[inline]
    fn hw_ba_rx_setup_vif(
        &mut self,
         if_idx: u8,
        peer_mac: &MacAddr,
        tid: u8,
        ssn: u16,
        win_size: u8,
    ) -> bool {
        self.inner
            .hw_ba_rx_setup_vif(if_idx, peer_mac, tid, ssn, win_size)
    }
    #[inline]
    fn hw_ba_rx_teardown(&mut self, peer_mac: &MacAddr, tid: u8) {
        self.inner.hw_ba_rx_teardown(peer_mac, tid)
    }
    #[inline]
    fn get_iface_mac(&self, iface: sys::rs_mac_interface_type_t) -> MacAddr {
        self.inner.get_iface_mac(iface)
    }
    #[inline]
    fn post_wifi_event(&mut self, event_id: i32, data: &[u8]) {
        self.inner.post_wifi_event(event_id, data)
    }
    #[inline]
    fn notify_coex_tbtt(&mut self) {
        self.inner.notify_coex_tbtt()
    }
    #[inline]
    fn log(&self, level: u8, tag: &str, msg: &str) {
        self.inner.log(level, tag, msg)
    }
}

/// Combined 802.11s Mesh + SoftAP stack sharing a single radio channel.
///
/// Must remain Drop-free and valid from all-zero bytes (see `StackStorage`).
#[repr(C)]
pub struct MeshApStack<IO: MacBackendIo> {
    pub mesh: MeshNode<IO>,
    pub ap: ApCore<IO>,
    pub ap_rates: PeerRateTable,
    pub ap_ba: BaSessionTable,
    pub ap_ampdu_tx: TxAmpduCollector,
    pub ap_ba_scratch: BaRxScratch,
    pub cap: BridgeCapture,
    pub announced_auth_macs: [MacAddr; MAX_AP_CLIENTS],
    pub last_estab_peers: u8,
    pub bridge_ap_to_mesh: u32,
    pub bridge_mesh_to_ap: u32,
    pub mesh_tx_fail: u32,
    pub ap_tx_fail: u32,
}

impl<IO: MacBackendIo> MeshApStack<IO> {
    fn build_ap_cfg(cfg: &OpenMacConfig, ap_mac: MacAddr) -> ApConfig {
        let mut acfg = ApConfig::from_runtime(cfg, ap_mac, true);
        // Keep software CCMP-128 in MeshAp so both 4-addr mesh and 2-addr SoftAP
        // frames share deterministic per-VIF software decryption and 64-PN replay
        // protection without cross-VIF hardware key-slot contention.
        acfg.hw_crypto_enabled = false;
        // Enable outbound TX A-MPDU batching (`ampdu_enabled`) while declining
        // incoming RX ADDBA (`ampdu_rx_enabled = false`, `ampdu_rx_hw = false`)
        // so `WIFI_MAC_RX_AGG_CTRL` bit 27 stays 0 on ESP32-S3 dual-VIF MeshAp
        // (avoiding the dual-VIF hardware RX-AGG DMA halt while keeping single-MPDU
        // HW-ACKed uplink at >6 Mbps and TX A-MPDU downlink at >7 Mbps).
        acfg.ampdu_enabled = cfg.ampdu_enabled;
        acfg.ampdu_rx_enabled = false;
        acfg.ampdu_rx_hw = false;
        // Keep standard 100 TU (102.4 ms) SoftAP beacon period in MeshAp so 1 Mbps DSSS
        // beacons (~1.8 ms TX-deafness each) do not burn 4.5% of shared single-channel
        // airtime while `tx_sw_q_ap` parks `PM=1` frames without dead-air retries.
        acfg.beacon_interval_tu = 100;
        acfg.hw_filter_slot = 1;
        acfg.netif_iface = sys::rs_mac_interface_type_t::AP_2_MAC_INTERFACE_TYPE;
        acfg
    }

    fn build_mesh_cfg(cfg: &OpenMacConfig) -> MeshConfig {
        let mut mcfg = MeshConfig::from(cfg);
        mcfg.hw_crypto_enabled = false;
        mcfg.hw_crypto_mesh_data = false;
        // Enable outbound TX A-MPDU on the Mesh VIF while declining incoming RX
        // ADDBA (`ampdu_rx_enabled = false`) so `WIFI_MAC_RX_AGG_CTRL` bit 27
        // stays 0 in dual-VIF MeshAp mode.
        mcfg.ampdu_enabled = cfg.ampdu_enabled;
        mcfg.ampdu_rx_enabled = false;
        mcfg
    }

    pub fn init(
        &mut self,
        cfg: &OpenMacConfig,
        mesh_mac: MacAddr,
        ap_mac: MacAddr,
        now_us: i64,
        io: &mut IO,
    ) {
        let mcfg = Self::build_mesh_cfg(cfg);
        let acfg = Self::build_ap_cfg(cfg, ap_mac);
        self.ap_rates.clear();
        self.ap_ba
            .set_reorder_timeout_us(crate::ampdu::DEFAULT_REORDER_TIMEOUT_US);
        self.ap_ba
            .set_addba_timeout_us(crate::ampdu::DEFAULT_ADDBA_TIMEOUT_US);
        let _ = self.mesh.init(mcfg, mesh_mac, now_us, io);
        self.ap.init(acfg, now_us, &mut self.ap_rates);
        self.cap.reset();
        self.announced_auth_macs = [ZERO_MAC; MAX_AP_CLIENTS];
        self.last_estab_peers = 0;
        self.bridge_ap_to_mesh = 0;
        self.bridge_mesh_to_ap = 0;
        self.mesh_tx_fail = 0;
        self.ap_tx_fail = 0;
    }

    #[inline]
    pub fn cap_dropped(&self) -> u32 {
        self.cap.dropped()
    }

    #[inline]
    pub fn has_awake_ps_pending(&self) -> bool {
        self.ap.has_awake_ps_pending()
    }

    #[inline]
    pub fn is_ap_client_sleeping(&self, mac: &MacAddr) -> bool {
        self.ap.is_ap_client_sleeping(mac)
    }

    pub fn start(&mut self, cfg: &OpenMacConfig, mesh_mac: MacAddr, now_us: i64, io: &mut IO) {
        if self.ap.active {
            return;
        }
        let mcfg = Self::build_mesh_cfg(cfg);
        let _ = self.mesh.init(mcfg, mesh_mac, now_us, io);
        // MeshNode::init already set the channel and installed slot 0 mesh filter.
        // Pass set_channel = false so ApCore keeps the same channel and adds slot 1 AP filter.
        let _ = self.ap.start(now_us, io, false);
        self.ap
            .offset_next_beacon_us(MESH_INIT_BEACON_DELAY_US + AP_BEACON_STAGGER_US);
    }

    pub fn stop(&mut self, now_us: i64, io: &mut IO) {
        self.ap.stop(
            now_us,
            io,
            &mut self.ap_rates,
            &mut self.ap_ba,
            &mut self.ap_ampdu_tx,
        );
    }

    pub fn update_config(&mut self, cfg: &OpenMacConfig, mesh_mac: MacAddr, ap_mac: MacAddr, now_us: i64, io: &mut IO) {
        let mcfg = Self::build_mesh_cfg(cfg);
        let acfg = Self::build_ap_cfg(cfg, ap_mac);
        let mesh_unchanged = self.mesh.channel() == mcfg.channel
            && self.mesh.bandwidth() == mcfg.bandwidth
            && self.mesh.peering.cfg.mesh_id_len == mcfg.mesh_id_len
            && self.mesh.peering.cfg.mesh_id[..mcfg.mesh_id_len] == mcfg.mesh_id[..mcfg.mesh_id_len]
            && self.mesh.peering.cfg.passphrase_len == mcfg.passphrase_len
            && self.mesh.peering.cfg.passphrase[..mcfg.passphrase_len] == mcfg.passphrase[..mcfg.passphrase_len]
            && self.mesh.peering.cfg.sae_enabled == mcfg.sae_enabled
            && self.mesh.peering.cfg.h2e_enabled == mcfg.h2e_enabled;
        if !mesh_unchanged {
            let _ = self.mesh.init(mcfg, mesh_mac, now_us, io);
        }
        self.ap.update_config(acfg, &mut self.ap_rates);
        if !self.ap.active || !mesh_unchanged {
            let _ = self.ap.start(now_us, io, false);
        }
    }

    fn is_own_ap_client(&self, mac: &MacAddr) -> bool {
        self.ap
            .find_client(mac)
            .is_some_and(|c| c.state == ApClientState::Authorized)
    }

    fn sync_ap_proxy_announcements(&mut self, now_us: i64, io: &mut IO) {
        let estab = self.mesh.peering.estab_count();
        if estab > self.last_estab_peers {
            // A new mesh peer came up (e.g. boot or post-drop re-peering): force a
            // fresh PXU announcement for every currently authorised AP client.
            self.announced_auth_macs = [ZERO_MAC; MAX_AP_CLIENTS];
        }
        self.last_estab_peers = estab;

        for (i, c) in self.ap.clients.iter().enumerate() {
            if c.in_use && c.state == ApClientState::Authorized {
                let mac = c.mac;
                if self.announced_auth_macs[i] != mac {
                    // Always record in local_proxies so replies/lookups know this STA is local.
                    let _ = self.mesh.fwd.learn_local_proxy(&mac, now_us);
                    if estab > 0 {
                        // Announce immediately via PXU once at least one peer is ESTAB.
                        let _ = self.mesh.fwd.send_pxu(&mut self.mesh.peering, &mac, false, io);
                        self.announced_auth_macs[i] = mac;
                    }
                }
            } else {
                self.announced_auth_macs[i] = ZERO_MAC;
            }
        }
    }

    fn dispatch_captured(&mut self, now_us: i64, io: &mut IO) {
        self.sync_ap_proxy_announcements(now_us, io);
        let n = self.cap.count();
        if n == 0 {
            return;
        }
        let mesh_mac = self.mesh.own_mac();
        let ap_mac = self.ap.cfg.own_mac;
        for i in 0..n {
            let Some((iface, eth)) = self.cap.get(i) else {
                continue;
            };
            if eth.len() < 14 {
                continue;
            }
            let mut da = ZERO_MAC;
            let mut sa = ZERO_MAC;
            da.copy_from_slice(&eth[0..6]);
            sa.copy_from_slice(&eth[6..12]);
            let mcast = is_mcast_mac(&da);

            if iface == sys::rs_mac_interface_type_t::AP_2_MAC_INTERFACE_TYPE {
                // AP client -> bridge to mesh (and local netif for mcast / local DA).
                if mcast {
                    let _ = io.rx_to_netif(
                        sys::rs_mac_interface_type_t::MESH_1_MAC_INTERFACE_TYPE,
                        eth,
                    );
                    if self.mesh.on_tx_ethernet(eth, now_us, io) {
                        self.bridge_ap_to_mesh = self.bridge_ap_to_mesh.saturating_add(1);
                    }
                } else if da == mesh_mac || da == ap_mac {
                    let _ = io.rx_to_netif(
                        sys::rs_mac_interface_type_t::MESH_1_MAC_INTERFACE_TYPE,
                        eth,
                    );
                } else if self.mesh.on_tx_ethernet(eth, now_us, io) {
                    self.bridge_ap_to_mesh = self.bridge_ap_to_mesh.saturating_add(1);
                }
            } else {
                // Mesh -> bridge to AP clients (and local netif for mcast / local DA).
                // Only treat `SA == local AP client` as a roam-out on unicast frames
                // (`!mcast`) after at least `ROAM_OUT_STALE_AGE_US` (1.0 s) of direct
                // 802.11 silence: dual-band / Linux-bridged mesh gateways frequently
                // reflect a local client's multicast (IPv6 MLD/NS/RS, mDNS, ARP) back
                // onto the mesh under the gateway's own Mesh SA while the client is
                // actively transmitting directly to this SoftAP.
                if !mcast && self.is_own_ap_client(&sa) && sa != ap_mac && sa != mesh_mac {
                    if let Some(age_us) = self.ap.client_last_seen_age_us(&sa, now_us) {
                        if age_us >= ROAM_OUT_STALE_AGE_US {
                            {
                                const HEX: &[u8; 16] = b"0123456789abcdef";
                                let mut lbuf = [0u8; 72];
                                let prefix = b"mesh_ap evict roamed mac=";
                                lbuf[..prefix.len()].copy_from_slice(prefix);
                                let mut p = prefix.len();
                                for (bi, &b) in sa.iter().enumerate() {
                                    if bi > 0 {
                                        lbuf[p] = b':';
                                        p += 1;
                                    }
                                    lbuf[p] = HEX[(b >> 4) as usize];
                                    lbuf[p + 1] = HEX[(b & 0x0f) as usize];
                                    p += 2;
                                }
                                let atag = b" age_ms=";
                                lbuf[p..p + atag.len()].copy_from_slice(atag);
                                p += atag.len();
                                let mut ms = age_us / 1_000;
                                let mut digits = [0u8; 12];
                                let mut dn = 0usize;
                                if ms == 0 {
                                    digits[0] = b'0';
                                    dn = 1;
                                } else {
                                    while ms > 0 {
                                        digits[dn] = b'0' + (ms % 10) as u8;
                                        dn += 1;
                                        ms /= 10;
                                    }
                                }
                                while dn > 0 {
                                    dn -= 1;
                                    lbuf[p] = digits[dn];
                                    p += 1;
                                }
                                if let Ok(msg) = core::str::from_utf8(&lbuf[..p]) {
                                    io.log(3, "rust_mac", msg);
                                }
                            }
                            let _ = self.ap.evict_roamed_client(
                                &sa,
                                now_us,
                                io,
                                &mut self.ap_rates,
                                &mut self.ap_ba,
                                &mut self.ap_ampdu_tx,
                            );
                            for m in &mut self.announced_auth_macs {
                                if *m == sa {
                                    *m = ZERO_MAC;
                                }
                            }
                        }
                    }
                }
                let from_own_ap = self.is_own_ap_client(&sa);
                if mcast {
                    let _ = io.rx_to_netif(
                        sys::rs_mac_interface_type_t::MESH_1_MAC_INTERFACE_TYPE,
                        eth,
                    );
                    if !from_own_ap
                        && self.ap.authorized_count() > 0
                        && self.ap.on_tx_ethernet(
                            eth,
                            now_us,
                            io,
                            &mut self.ap_rates,
                            &mut self.ap_ba,
                            &mut self.ap_ampdu_tx,
                        )
                    {
                        self.bridge_mesh_to_ap = self.bridge_mesh_to_ap.saturating_add(1);
                    }
                } else if !from_own_ap && self.is_own_ap_client(&da) {
                    if self.ap.on_tx_ethernet(
                        eth,
                        now_us,
                        io,
                        &mut self.ap_rates,
                        &mut self.ap_ba,
                        &mut self.ap_ampdu_tx,
                    ) {
                        self.bridge_mesh_to_ap = self.bridge_mesh_to_ap.saturating_add(1);
                    }
                } else {
                    let _ = io.rx_to_netif(
                        sys::rs_mac_interface_type_t::MESH_1_MAC_INTERFACE_TYPE,
                        eth,
                    );
                }
            }
        }
        self.cap.clear();
    }

    pub fn on_rx_frame(
        &mut self,
        frame: &[u8],
        rx_ctrl: &RxFrameMeta,
        hw_crypto_status: RxCryptoStatus,
        now_us: i64,
        io: &mut IO,
    ) {
        if frame.len() < 10 {
            return;
        }
        let fc = u16::from_le_bytes([frame[0], frame[1]]);
        let ftype = ((fc >> 2) & 0x03) as u8;
        let mesh_mac = self.mesh.own_mac();
        let ap_mac = self.ap.cfg.own_mac;

        if ftype == FC_TYPE_CTRL {
            let ra: MacAddr = [
                frame[4], frame[5], frame[6], frame[7], frame[8], frame[9],
            ];
            if ra == ap_mac {
                let mut bio = BridgeCaptureIo::new(io, &mut self.cap);
                self.ap.on_rx_frame_tagged(
                    frame,
                    rx_ctrl,
                    hw_crypto_status,
                    now_us,
                    &mut bio,
                    &mut self.ap_rates,
                    &mut self.ap_ba,
                    &mut self.ap_ampdu_tx,
                    &mut self.ap_ba_scratch,
                    2,
                );
                self.dispatch_captured(now_us, io);
            } else if ra == mesh_mac {
                let mut bio = BridgeCaptureIo::new(io, &mut self.cap);
                self.mesh
                    .on_rx_frame(frame, rx_ctrl, hw_crypto_status, now_us, &mut bio);
                self.dispatch_captured(now_us, io);
            }
            return;
        }

        if frame.len() < 24 {
            return;
        }
        let Ok((hdr, _)) = MacHeader::parse(frame) else {
            return;
        };

        if ftype == FC_TYPE_DATA {
            if hdr.to_ds && !hdr.from_ds {
                // Client -> SoftAP
                let mut bio = BridgeCaptureIo::new(io, &mut self.cap);
                self.ap.on_rx_frame_tagged(
                    frame,
                    rx_ctrl,
                    hw_crypto_status,
                    now_us,
                    &mut bio,
                    &mut self.ap_rates,
                    &mut self.ap_ba,
                    &mut self.ap_ampdu_tx,
                    &mut self.ap_ba_scratch,
                    2,
                );
                self.dispatch_captured(now_us, io);
            } else if (hdr.to_ds && hdr.from_ds) || (!hdr.to_ds && hdr.from_ds) {
                // 4-addr mesh data or 3-addr mesh multicast
                let mut bio = BridgeCaptureIo::new(io, &mut self.cap);
                self.mesh
                    .on_rx_frame(frame, rx_ctrl, hw_crypto_status, now_us, &mut bio);
                self.dispatch_captured(now_us, io);
            }
            return;
        }

        if ftype == FC_TYPE_MGMT {
            let is_ap_req = matches!(
                hdr.subtype,
                FC_STYPE_PROBE_REQ | FC_STYPE_ASSOC_REQ | FC_STYPE_REASSOC_REQ
            );
            let route_ap = hdr.addr1 == ap_mac || (is_ap_req && hdr.addr1 == BROADCAST_MAC);
            let route_mesh = hdr.addr1 == mesh_mac || (!is_ap_req && hdr.addr1 == BROADCAST_MAC);

            if route_ap {
                let mut bio = BridgeCaptureIo::new(io, &mut self.cap);
                self.ap.on_rx_frame_tagged(
                    frame,
                    rx_ctrl,
                    hw_crypto_status,
                    now_us,
                    &mut bio,
                    &mut self.ap_rates,
                    &mut self.ap_ba,
                    &mut self.ap_ampdu_tx,
                    &mut self.ap_ba_scratch,
                    2,
                );
                self.dispatch_captured(now_us, io);
            }
            if route_mesh {
                let mut bio = BridgeCaptureIo::new(io, &mut self.cap);
                self.mesh
                    .on_rx_frame(frame, rx_ctrl, hw_crypto_status, now_us, &mut bio);
                self.dispatch_captured(now_us, io);
            }
        }
    }

    pub fn on_tx_netif(&mut self, eth_frame: &[u8], now_us: i64, io: &mut IO) -> bool {
        if eth_frame.len() < 14 {
            return false;
        }
        let mut da = ZERO_MAC;
        da.copy_from_slice(&eth_frame[0..6]);
        if is_mcast_mac(&da) {
            let m = self.mesh.on_tx_ethernet(eth_frame, now_us, io);
            let a = if self.ap.authorized_count() > 0 {
                self.ap.on_tx_ethernet(
                    eth_frame,
                    now_us,
                    io,
                    &mut self.ap_rates,
                    &mut self.ap_ba,
                    &mut self.ap_ampdu_tx,
                )
            } else {
                false
            };
            m || a
        } else if self.is_own_ap_client(&da) {
            self.ap.on_tx_ethernet(
                eth_frame,
                now_us,
                io,
                &mut self.ap_rates,
                &mut self.ap_ba,
                &mut self.ap_ampdu_tx,
            )
        } else {
            self.mesh.on_tx_ethernet(eth_frame, now_us, io)
        }
    }

    pub fn on_tx_status(&mut self, status: &TxOutcome, now_us: i64, io: &mut IO) {
        if self.ap.find_client(&status.peer_mac).is_some() {
            if !status.acked && !is_mcast_mac(&status.peer_mac) {
                self.ap_tx_fail = self.ap_tx_fail.saturating_add(1);
            }
            self.ap.on_tx_status(status, now_us, &mut self.ap_rates);
            // An AP completion freed one of the 3 shared HW data slots (`1..=3`):
            // immediately flush any ready `mesh.ampdu_tx` batches and drain `mesh.fwd`
            // backlog before or alongside SoftAP A-MPDU refill.
            self.mesh.on_shared_tx_slot_freed(now_us, io);
        } else {
            if !status.acked && !is_mcast_mac(&status.peer_mac) {
                self.mesh_tx_fail = self.mesh_tx_fail.saturating_add(1);
            }
            self.mesh.on_tx_status(status, now_us, io);
        }
        // Snapshot `hw_frontier_ssn` for any failed A-MPDU batch BEFORE refilling
        // the freed hardware slot with newer staged batches; emit the BAR on `tick`
        // so slot-0 BAR never overtakes concurrent in-flight sibling HW slots 1..=3.
        self.ap
            .stage_pending_ampdu_bars(&self.ap_ba, &mut self.ap_ampdu_tx);
        let _ = self
            .ap_ampdu_tx
            .flush_ready_on_tx_complete(now_us, AMPDU_FLUSH_AGE_US, io);
        self.ap.drain_awake_ps_clients(
            now_us,
            io,
            &mut self.ap_rates,
            &mut self.ap_ba,
            &mut self.ap_ampdu_tx,
        );
    }

    pub fn tick(&mut self, now_us: i64, io: &mut IO) {
        // 1. Tick MeshNode (captures any delayed/flushed RX frames for the bridge).
        {
            let mut bio = BridgeCaptureIo::new(io, &mut self.cap);
            self.mesh.tick(now_us, &mut bio);
        }
        self.dispatch_captured(now_us, io);

        // 2. Keep AP channel synced if mesh completed a CSA switch, preserving
        //    the +51.2 ms half-TBTT beacon stagger relative to MeshNode.
        let mch = self.mesh.channel();
        let mbw = self.mesh.bandwidth();
        if self.ap.cfg.channel != mch || self.ap.cfg.bandwidth != mbw {
            self.ap.on_channel_changed(mch, mbw, now_us);
            self.ap.offset_next_beacon_us(AP_BEACON_STAGGER_US);
        }

        // 3. Flush AP TX A-MPDU queues and deliver aged RX BA reorder frames.
        let _ = self
            .ap_ampdu_tx
            .flush_expired(now_us, AMPDU_FLUSH_AGE_US, io);
        self.ap
            .drain_ready_pending_bars(&self.ap_ba, &mut self.ap_ampdu_tx, io);

        let mut out_cnt = 0usize;
        let mut expired = [(ZERO_MAC, 0u8); 8];
        let mut exp_cnt = 0usize;
        let scratch = &mut self.ap_ba_scratch;
        self.ap_ba.ampdu_tick(
            now_us,
            |_peer, _tid, _seq, mpdu| {
                if out_cnt < scratch.mpdus.len()
                    && mpdu.len() <= MAX_AMPDU_FRAME_LEN
                    && !mpdu.is_empty()
                {
                    scratch.mpdus[out_cnt].0[..mpdu.len()].copy_from_slice(mpdu);
                    scratch.mpdus[out_cnt].1 = mpdu.len() as u16;
                    out_cnt += 1;
                }
            },
            |ev| {
                if let AmpduTickEvent::RxSessionExpired { peer_mac, tid } = ev {
                    if exp_cnt < expired.len() {
                        expired[exp_cnt] = (peer_mac, tid);
                        exp_cnt += 1;
                    }
                }
            },
        );

        for idx in 0..out_cnt {
            let mlen = self.ap_ba_scratch.mpdus[idx].1 as usize;
            if mlen > 1 {
                let hdr_byte = self.ap_ba_scratch.mpdus[idx].0[0];
                let st = match hdr_byte & 0x03 {
                    1 => RxCryptoStatus::HwOk,
                    2 => RxCryptoStatus::HwKeyMiss,
                    _ => RxCryptoStatus::None,
                };
                let mut bio = BridgeCaptureIo::new(io, &mut self.cap);
                self.ap.deliver_data_mpdu(
                    &self.ap_ba_scratch.mpdus[idx].0[1..mlen],
                    st,
                    now_us,
                    &mut bio,
                    &mut self.ap_rates,
                    &mut self.ap_ba,
                    &mut self.ap_ampdu_tx,
                );
                self.dispatch_captured(now_us, io);
            }
        }
        for &(peer_mac, tid) in expired.iter().take(exp_cnt) {
            io.hw_ba_rx_teardown(&peer_mac, tid);
        }

        // 4. Tick SoftAP (beacons, handshake retries, idle expiry).
        self.ap.tick(
            now_us,
            io,
            &mut self.ap_rates,
            &mut self.ap_ba,
            &mut self.ap_ampdu_tx,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frame::{ACTION_CAT_MESH, ACTION_MESH_PROXY_UPDATE, FC_STYPE_ACTION, FC_STYPE_DEAUTH};
    use crate::mesh_peering::MpmState;
    use crate::rate::PHY_RATE_MCS0_LGI;
    use crate::types::AuthMode;

    #[derive(Clone)]
    struct TxPkt {
        payload: std::vec::Vec<u8>,
    }

    struct MockIo {
        tx: std::vec::Vec<TxPkt>,
        rx_eth: std::vec::Vec<(sys::rs_mac_interface_type_t, std::vec::Vec<u8>)>,
        last_ba_rx_vif: Option<(u8, MacAddr, u8, u16, u8)>,
        seed: u64,
    }

    impl MockIo {
        fn new(seed: u64) -> Self {
            Self {
                tx: std::vec::Vec::new(),
                rx_eth: std::vec::Vec::new(),
                last_ba_rx_vif: None,
                seed,
            }
        }
    }

    impl MacBackendIo for MockIo {
        fn now_us(&self) -> i64 {
            0
        }
        fn fill_random(&mut self, out: &mut [u8]) -> Result<(), ()> {
            for b in out.iter_mut() {
                self.seed = self
                    .seed
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                *b = (self.seed >> 33) as u8;
            }
            Ok(())
        }
        fn tx_80211(&mut self, req: TxFrameRequest<'_>) -> Result<(), ()> {
            self.tx.push(TxPkt {
                payload: req.payload.to_vec(),
            });
            Ok(())
        }
        fn tx_ampdu_batch(
            &mut self,
            requests: &[TxFrameRequest<'_>],
            _tid: u8,
            _flags: u8,
            _crypto_key_slot: u8,
            _rate: u32,
            _tx_ctx: usize,
        ) -> Result<(), ()> {
            for r in requests {
                self.tx.push(TxPkt {
                    payload: r.payload.to_vec(),
                });
            }
            Ok(())
        }
        fn rx_to_netif(
            &mut self,
            iface: sys::rs_mac_interface_type_t,
            eth_frame: &[u8],
        ) -> Result<(), ()> {
            self.rx_eth.push((iface, eth_frame.to_vec()));
            Ok(())
        }
        fn mark_iface_up(&mut self, _: sys::rs_mac_interface_type_t) {}
        fn mark_iface_down(&mut self, _: sys::rs_mac_interface_type_t) {}
        fn change_channel_ex(&mut self, _: u8, _: ChannelBandwidth) {}
        fn set_operating_mode(&mut self, _: OperatingMode) {}
        fn filters_set_scanning(&mut self, _: u8, _: &MacAddr) {}
        fn filters_set_client(&mut self, _: u8, _: &MacAddr, _: &MacAddr) {}
        fn filters_set_ap(&mut self, _: u8, _: &MacAddr) {}
        fn filters_set_mesh(&mut self, _: u8, _: &MacAddr) {}
        fn hw_crypto_set_key(&mut self, _: u8, _: &MacAddr, _: KeyCipher, _: &[u8; 16], _: bool) -> bool {
            false
        }
        fn hw_crypto_clear_key(&mut self, _: u8) {}
        fn hw_ba_rx_setup(&mut self, _: &MacAddr, _: u8, _: u16, _: u8) -> bool {
            false
        }
        fn hw_ba_rx_setup_vif(
            &mut self,
            if_idx: u8,
            peer_mac: &MacAddr,
            tid: u8,
            ssn: u16,
            win_size: u8,
        ) -> bool {
            self.last_ba_rx_vif = Some((if_idx, *peer_mac, tid, ssn, win_size));
            true
        }
        fn hw_ba_rx_teardown(&mut self, _: &MacAddr, _: u8) {}
        fn get_iface_mac(&self, _: sys::rs_mac_interface_type_t) -> MacAddr {
            ZERO_MAC
        }
        fn post_wifi_event(&mut self, _: i32, _: &[u8]) {}
        fn notify_coex_tbtt(&mut self) {}
        fn log(&self, _: u8, _: &str, _: &str) {}
    }

    fn make_eth(da: MacAddr, sa: MacAddr, payload: &[u8]) -> std::vec::Vec<u8> {
        let mut out = std::vec::Vec::with_capacity(14 + payload.len());
        out.extend_from_slice(&da);
        out.extend_from_slice(&sa);
        out.extend_from_slice(&[0x08, 0x00]);
        out.extend_from_slice(payload);
        out
    }

    fn make_open_mesh_ap_cfg() -> OpenMacConfig {
        let mut cfg = OpenMacConfig::default();
        cfg.mode = OperatingMode::MeshAp;
        cfg.channel = 11;
        cfg.ap_ssid[..6].copy_from_slice(b"testap");
        cfg.ap_ssid_len = 6;
        cfg.ap_auth_mode = AuthMode::Open;
        cfg.mesh_id[..8].copy_from_slice(b"testmesh");
        cfg.mesh_id_len = 8;
        cfg.mesh_sae_enable = false;
        cfg.mesh_pmf_enable = false;
        cfg.ampdu_enabled = false;
        cfg
    }

    fn new_stack(
        mesh_mac: MacAddr,
        ap_mac: MacAddr,
        io: &mut MockIo,
    ) -> std::boxed::Box<MeshApStack<MockIo>> {
        let mut stack: std::boxed::Box<MeshApStack<MockIo>> =
            unsafe { std::boxed::Box::new(core::mem::zeroed()) };
        let cfg = make_open_mesh_ap_cfg();
        stack.init(&cfg, mesh_mac, ap_mac, 1_000, io);
        stack.start(&cfg, mesh_mac, 1_000, io);
        stack
    }

    fn add_estab_mesh_peer(stack: &mut MeshApStack<MockIo>, peer_mac: MacAddr) {
        let slot = &mut stack.mesh.peering.peers[0];
        slot.in_use = true;
        slot.mac = peer_mac;
        slot.mpm_state = MpmState::Estab;
        slot.local_link_id = 1;
        slot.peer_link_id = 2;
        slot.last_tx_us = 1_000;
    }

    fn add_auth_ap_client(stack: &mut MeshApStack<MockIo>, idx: usize, sta_mac: MacAddr) {
        let c = &mut stack.ap.clients[idx];
        c.in_use = true;
        c.mac = sta_mac;
        c.aid = (idx + 1) as u16;
        c.state = ApClientState::Authorized;
        c.last_seen_us = 1_000;
        let _ = stack.ap_rates.upsert_peer(
            &sta_mac,
            crate::rate::PeerRateCaps::default(),
            -40,
            false,
            1_000,
        );
    }

    fn count_pxu_frames(tx: &[TxPkt], target_mac: MacAddr) -> usize {
        let mut count = 0usize;
        for pkt in tx {
            if let Ok((hdr, hlen)) = MacHeader::parse(&pkt.payload) {
                if hdr.frame_type == crate::frame::FrameType::Mgmt
                    && hdr.subtype == FC_STYPE_ACTION
                    && pkt.payload.len() >= hlen + 2
                    && pkt.payload[hlen] == ACTION_CAT_MESH
                    && pkt.payload[hlen + 1] == ACTION_MESH_PROXY_UPDATE
                    && pkt.payload[hlen + 2..].windows(6).any(|w| w == target_mac)
                {
                    count += 1;
                }
            }
        }
        count
    }

    #[test]
    fn bridge_capture_arena_handles_burst_and_tracks_overflow() {
        let mut cap = BridgeCapture::new();
        // `BRIDGE_CAP_SLOTS` (36) frames all fit without dropping.
        for i in 0..BRIDGE_CAP_SLOTS {
            let eth = [i as u8; 64];
            assert!(cap
                .push(sys::rs_mac_interface_type_t::MESH_1_MAC_INTERFACE_TYPE, &eth)
                .is_ok());
        }
        assert_eq!(cap.count(), BRIDGE_CAP_SLOTS);
        assert_eq!(cap.dropped(), 0);
        for i in 0..BRIDGE_CAP_SLOTS {
            let (_, eth) = cap.get(i).unwrap();
            assert_eq!(eth.len(), 64);
            assert_eq!(eth[0], i as u8);
        }
        // `(BRIDGE_CAP_SLOTS + 1)`th frame overflows and increments `dropped`.
        assert!(cap
            .push(sys::rs_mac_interface_type_t::MESH_1_MAC_INTERFACE_TYPE, &[0xAA; 64])
            .is_err());
        assert_eq!(cap.dropped(), 1);
        // `clear()` resets queue position but preserves cumulative `dropped`.
        cap.clear();
        assert_eq!(cap.count(), 0);
        assert_eq!(cap.dropped(), 1);
        cap.reset();
        assert_eq!(cap.dropped(), 0);
    }

    #[test]
    fn bridge_ap_to_mesh_and_mesh_to_ap_unicast_and_mcast() {
        let mesh_mac: MacAddr = [0x02, 0x11, 0x22, 0x33, 0x44, 0x01];
        let ap_mac: MacAddr = [0x02, 0x11, 0x22, 0x33, 0x44, 0x02];
        let peer_mac: MacAddr = [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0x01];
        let sta_mac: MacAddr = [0x02, 0x55, 0x66, 0x77, 0x88, 0x01];
        let ext_mac: MacAddr = [0x02, 0x99, 0x88, 0x77, 0x66, 0x01];
        let mcast_mac: MacAddr = [0xFF; 6];

        let mut io = MockIo::new(42);
        let mut stack = new_stack(mesh_mac, ap_mac, &mut io);
        add_estab_mesh_peer(&mut stack, peer_mac);
        add_auth_ap_client(&mut stack, 0, sta_mac);
        io.tx.clear();

        // AP client -> external host via mesh.
        let eth_up = make_eth(ext_mac, sta_mac, b"ap-to-mesh");
        stack
            .cap
            .push(sys::rs_mac_interface_type_t::AP_2_MAC_INTERFACE_TYPE, &eth_up)
            .unwrap();
        stack.dispatch_captured(2_000, &mut io);
        assert_eq!(stack.bridge_ap_to_mesh, 1);
        assert_eq!(stack.bridge_mesh_to_ap, 0);
        assert!(io.rx_eth.is_empty());

        // External host -> AP client via mesh.
        io.tx.clear();
        let eth_down = make_eth(sta_mac, ext_mac, b"mesh-to-ap");
        stack
            .cap
            .push(sys::rs_mac_interface_type_t::MESH_1_MAC_INTERFACE_TYPE, &eth_down)
            .unwrap();
        stack.dispatch_captured(3_000, &mut io);
        assert_eq!(stack.bridge_mesh_to_ap, 1);
        assert!(io.rx_eth.is_empty());
        assert_eq!(io.tx.len(), 1);

        // AP client -> broadcast: delivered to local netif AND bridged to mesh.
        io.tx.clear();
        let eth_bcast_up = make_eth(mcast_mac, sta_mac, b"bcast-up");
        stack
            .cap
            .push(sys::rs_mac_interface_type_t::AP_2_MAC_INTERFACE_TYPE, &eth_bcast_up)
            .unwrap();
        stack.dispatch_captured(4_000, &mut io);
        assert_eq!(stack.bridge_ap_to_mesh, 2);
        assert_eq!(io.rx_eth.len(), 1);
        assert_eq!(io.rx_eth[0].1, eth_bcast_up);

        // Mesh -> broadcast: delivered to local netif AND bridged to AP.
        io.rx_eth.clear();
        io.tx.clear();
        let eth_bcast_down = make_eth(mcast_mac, ext_mac, b"bcast-down");
        stack
            .cap
            .push(sys::rs_mac_interface_type_t::MESH_1_MAC_INTERFACE_TYPE, &eth_bcast_down)
            .unwrap();
        stack.dispatch_captured(5_000, &mut io);
        assert_eq!(stack.bridge_mesh_to_ap, 2);
        assert_eq!(io.rx_eth.len(), 1);
        assert_eq!(io.tx.len(), 1);
    }

    #[test]
    fn on_tx_netif_multicast_skips_empty_ap() {
        let mesh_mac: MacAddr = [0x02, 0x11, 0x22, 0x33, 0x44, 0x01];
        let ap_mac: MacAddr = [0x02, 0x11, 0x22, 0x33, 0x44, 0x02];
        let peer_mac: MacAddr = [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0x01];

        let mut io = MockIo::new(7);
        let mut stack = new_stack(mesh_mac, ap_mac, &mut io);
        add_estab_mesh_peer(&mut stack, peer_mac);
        io.tx.clear();

        let eth_bcast = make_eth([0xFF; 6], mesh_mac, b"hello");
        assert!(stack.on_tx_netif(&eth_bcast, 2_000, &mut io));
        // Only the mesh broadcast should be transmitted when no AP client is connected.
        assert_eq!(io.tx.len(), 1);
    }

    #[test]
    fn roam_in_pxu_deferred_until_estab_and_handles_slot_reuse() {
        let mesh_mac: MacAddr = [0x02, 0x11, 0x22, 0x33, 0x44, 0x01];
        let ap_mac: MacAddr = [0x02, 0x11, 0x22, 0x33, 0x44, 0x02];
        let peer_mac: MacAddr = [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0x01];
        let sta_a: MacAddr = [0x02, 0x55, 0x66, 0x77, 0x88, 0x0A];
        let sta_b: MacAddr = [0x02, 0x55, 0x66, 0x77, 0x88, 0x0B];

        let mut io = MockIo::new(99);
        let mut stack = new_stack(mesh_mac, ap_mac, &mut io);
        io.tx.clear();

        // Client A authorises before any mesh peer is ESTAB.
        add_auth_ap_client(&mut stack, 0, sta_a);
        stack.sync_ap_proxy_announcements(2_000, &mut io);
        assert_eq!(count_pxu_frames(&io.tx, sta_a), 0);
        assert_eq!(stack.announced_auth_macs[0], ZERO_MAC);

        // Mesh peer comes up: next sync must immediately send PXU for Client A.
        add_estab_mesh_peer(&mut stack, peer_mac);
        stack.sync_ap_proxy_announcements(3_000, &mut io);
        assert_eq!(count_pxu_frames(&io.tx, sta_a), 1);
        assert_eq!(stack.announced_auth_macs[0], sta_a);

        // Client B replaces Client A in the exact same slot 0 without an intervening sync.
        io.tx.clear();
        add_auth_ap_client(&mut stack, 0, sta_b);
        stack.sync_ap_proxy_announcements(4_000, &mut io);
        assert_eq!(count_pxu_frames(&io.tx, sta_b), 1);
        assert_eq!(stack.announced_auth_macs[0], sta_b);
    }

    #[test]
    fn roam_out_evicts_stale_client_quietly_and_allows_roam_back_pxu() {
        let mesh_mac: MacAddr = [0x02, 0x11, 0x22, 0x33, 0x44, 0x01];
        let ap_mac: MacAddr = [0x02, 0x11, 0x22, 0x33, 0x44, 0x02];
        let peer_mac: MacAddr = [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0x01];
        let sta_mac: MacAddr = [0x02, 0x55, 0x66, 0x77, 0x88, 0x01];
        let ext_mac: MacAddr = [0x02, 0x99, 0x88, 0x77, 0x66, 0x01];

        let mut io = MockIo::new(123);
        let mut stack = new_stack(mesh_mac, ap_mac, &mut io);
        add_estab_mesh_peer(&mut stack, peer_mac);
        add_auth_ap_client(&mut stack, 0, sta_mac);
        stack.sync_ap_proxy_announcements(2_000, &mut io);
        assert_eq!(stack.announced_auth_macs[0], sta_mac);
        io.tx.clear();

        // A unicast frame arrives from the mesh with SA == our local AP client after >= 1.0 s
        // of local 802.11 silence (it genuinely roamed away).
        let eth_roamed = make_eth(ext_mac, sta_mac, b"roamed-away");
        stack
            .cap
            .push(sys::rs_mac_interface_type_t::MESH_1_MAC_INTERFACE_TYPE, &eth_roamed)
            .unwrap();
        stack.dispatch_captured(1_003_000, &mut io);

        assert!(!stack.is_own_ap_client(&sta_mac));
        assert_eq!(stack.announced_auth_macs[0], ZERO_MAC);
        // Must NOT emit a Deauth frame over the air.
        let sent_deauth = io.tx.iter().any(|p| {
            MacHeader::parse(&p.payload).is_ok_and(|(h, _)| {
                h.frame_type == crate::frame::FrameType::Mgmt && h.subtype == FC_STYPE_DEAUTH
            })
        });
        assert!(!sent_deauth);

        // If the client later roams back, a fresh PXU must be emitted.
        io.tx.clear();
        add_auth_ap_client(&mut stack, 0, sta_mac);
        stack.sync_ap_proxy_announcements(1_004_000, &mut io);
        assert_eq!(count_pxu_frames(&io.tx, sta_mac), 1);
    }

    #[test]
    fn reflected_multicast_and_fresh_unicast_do_not_evict_active_ap_client() {
        let mesh_mac: MacAddr = [0x02, 0x11, 0x22, 0x33, 0x44, 0x01];
        let ap_mac: MacAddr = [0x02, 0x11, 0x22, 0x33, 0x44, 0x02];
        let peer_mac: MacAddr = [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0x01];
        let sta_mac: MacAddr = [0x02, 0x55, 0x66, 0x77, 0x88, 0x01];
        let ext_mac: MacAddr = [0x02, 0x99, 0x88, 0x77, 0x66, 0x01];
        let ipv6_mdns_mcast: MacAddr = [0x33, 0x33, 0x00, 0x00, 0x00, 0xFB];

        let mut io = MockIo::new(321);
        let mut stack = new_stack(mesh_mac, ap_mac, &mut io);
        add_estab_mesh_peer(&mut stack, peer_mac);
        add_auth_ap_client(&mut stack, 0, sta_mac);
        stack.sync_ap_proxy_announcements(2_000, &mut io);
        assert_eq!(stack.announced_auth_macs[0], sta_mac);
        io.tx.clear();

        // 1) Reflected multicast/broadcast from mesh (`da[0] & 1 == 1`, `sa == sta_mac`)
        //    must NEVER evict the local SoftAP client, even if > 1.0 s elapsed since last RX.
        let eth_mcast = make_eth(ipv6_mdns_mcast, sta_mac, b"mdns-or-mldv2");
        stack
            .cap
            .push(sys::rs_mac_interface_type_t::MESH_1_MAC_INTERFACE_TYPE, &eth_mcast)
            .unwrap();
        stack.dispatch_captured(2_500_000, &mut io);
        assert!(stack.is_own_ap_client(&sta_mac));
        assert_eq!(stack.announced_auth_macs[0], sta_mac);

        let eth_bcast = make_eth(BROADCAST_MAC, sta_mac, b"arp-or-dhcp");
        stack
            .cap
            .push(sys::rs_mac_interface_type_t::MESH_1_MAC_INTERFACE_TYPE, &eth_bcast)
            .unwrap();
        stack.dispatch_captured(3_000_000, &mut io);
        assert!(stack.is_own_ap_client(&sta_mac));

        // 2) Reflected unicast while client was directly seen < 1.0 s ago must NOT evict it.
        stack.ap.clients[0].last_seen_us = 3_000_000;
        let eth_unicast = make_eth(ext_mac, sta_mac, b"bridged-echo");
        stack
            .cap
            .push(sys::rs_mac_interface_type_t::MESH_1_MAC_INTERFACE_TYPE, &eth_unicast)
            .unwrap();
        stack.dispatch_captured(3_999_999, &mut io);
        assert!(stack.is_own_ap_client(&sta_mac));
        assert_eq!(stack.announced_auth_macs[0], sta_mac);

        // 3) Unicast from mesh once client has been silent locally >= 1.0 s DOES evict it.
        stack
            .cap
            .push(sys::rs_mac_interface_type_t::MESH_1_MAC_INTERFACE_TYPE, &eth_unicast)
            .unwrap();
        stack.dispatch_captured(4_000_000, &mut io);
        assert!(!stack.is_own_ap_client(&sta_mac));
        assert_eq!(stack.announced_auth_macs[0], ZERO_MAC);
    }

    #[test]
    fn tx_status_tracks_ap_and_mesh_failures_without_counting_bcast() {
        let mesh_mac: MacAddr = [0x02, 0x11, 0x22, 0x33, 0x44, 0x01];
        let ap_mac: MacAddr = [0x02, 0x11, 0x22, 0x33, 0x44, 0x02];
        let peer_mac: MacAddr = [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0x01];
        let sta_mac: MacAddr = [0x02, 0x55, 0x66, 0x77, 0x88, 0x01];

        let mut io = MockIo::new(55);
        let mut stack = new_stack(mesh_mac, ap_mac, &mut io);
        add_estab_mesh_peer(&mut stack, peer_mac);
        add_auth_ap_client(&mut stack, 0, sta_mac);

        let ap_fail = TxOutcome {
            peer_mac: sta_mac,
            rate: PHY_RATE_MCS0_LGI,
            flags: 0,
            retry_count: 3,
            acked: false,
            tx_ctx: 0,
        };
        let mesh_fail = TxOutcome {
            peer_mac,
            rate: PHY_RATE_MCS0_LGI,
            flags: 0,
            retry_count: 3,
            acked: false,
            tx_ctx: 0,
        };
        let bcast_unacked = TxOutcome {
            peer_mac: BROADCAST_MAC,
            rate: PHY_RATE_MCS0_LGI,
            flags: 0,
            retry_count: 0,
            acked: false,
            tx_ctx: 0,
        };

        stack.on_tx_status(&ap_fail, 2_000, &mut io);
        stack.on_tx_status(&mesh_fail, 2_100, &mut io);
        stack.on_tx_status(&bcast_unacked, 2_200, &mut io);
        assert_eq!(stack.ap_tx_fail, 1);
        assert_eq!(stack.mesh_tx_fail, 1);

        // Short frame must never panic.
        let meta = RxFrameMeta {
            rssi: -40,
            rate: 0,
            mcs: 0,
            sig_mode: 0,
            cwb: false,
            sgi: false,
            channel: 11,
            secondary_channel: 0,
            filter_match: 0,
            timestamp_us: 0,
            hw_crypto: RxCryptoStatus::None,
        };
        stack.on_rx_frame(&[0xD4, 0x00, 0x00], &meta, RxCryptoStatus::None, 2_300, &mut io);
    }

    #[test]
    fn ap_hw_crypto_disabled_ht_and_ampdu_honour_cfg_and_ba_rx_vif_forwarding() {
        let ap_mac: MacAddr = [0x02, 0x11, 0x22, 0x33, 0x44, 0x02];
        let sta_mac: MacAddr = [0x02, 0x55, 0x66, 0x77, 0x88, 0x01];

        let mut cfg = make_open_mesh_ap_cfg();
        cfg.hw_crypto_enabled = true;
        cfg.ht_enabled = true;
        cfg.ampdu_enabled = true;
        let acfg = MeshApStack::<MockIo>::build_ap_cfg(&cfg, ap_mac);
        let mcfg = MeshApStack::<MockIo>::build_mesh_cfg(&cfg);
        assert!(!acfg.hw_crypto_enabled);
        assert!(acfg.ht_enabled);
        // Option B: TX-only A-MPDU on both VIFs (`ampdu_enabled = true` for
        // outbound TX ADDBA + `tx_ampdu_batch`, `ampdu_rx_enabled = false` +
        // `ampdu_rx_hw = false` so `WIFI_MAC_RX_AGG_CTRL` bit 27 stays 0).
        assert!(acfg.ampdu_enabled);
        assert!(!acfg.ampdu_rx_enabled);
        assert!(!acfg.ampdu_rx_hw);
        assert_eq!(acfg.beacon_interval_tu, 100);
        assert_eq!(acfg.hw_filter_slot, 1);
        assert!(!mcfg.hw_crypto_enabled);
        assert!(!mcfg.hw_crypto_mesh_data);
        assert!(mcfg.ht_enabled);
        assert!(mcfg.ampdu_enabled);
        assert!(!mcfg.ampdu_rx_enabled);

        cfg.ampdu_enabled = false;
        let acfg_off = MeshApStack::<MockIo>::build_ap_cfg(&cfg, ap_mac);
        let mcfg_off = MeshApStack::<MockIo>::build_mesh_cfg(&cfg);
        assert!(!acfg_off.ampdu_enabled);
        assert!(!acfg_off.ampdu_rx_enabled);
        assert!(!acfg_off.ampdu_rx_hw);
        assert!(!mcfg_off.ampdu_enabled);
        assert!(!mcfg_off.ampdu_rx_enabled);

        let mut io = MockIo::new(11);
        let mut cap = BridgeCapture::new();
        {
            let mut bio = BridgeCaptureIo::new(&mut io, &mut cap);
            assert!(bio.hw_ba_rx_setup_vif(1, &sta_mac, 0, 42, 8));
        }
        assert_eq!(io.last_ba_rx_vif, Some((1, sta_mac, 0, 42, 8)));

        // BridgeCapture must absorb a full 32-frame S3 BA window burst (plus margin)
        // of 1514-byte Ethernet frames with zero drops.
        cap.reset();
        let mtu_frame = [0xAAu8; 1514];
        for _ in 0..36 {
            assert!(cap
                .push(sys::rs_mac_interface_type_t::AP_2_MAC_INTERFACE_TYPE, &mtu_frame)
                .is_ok());
        }
        assert_eq!(cap.count(), 36);
        assert_eq!(cap.dropped(), 0);

        // Incoming ADDBA Request from an authorised SoftAP client in MeshAp must
        // be declined (`BA_STATUS_DECLINED = 37`) without arming `hw_ba_rx_setup_vif`,
        // while outbound TX ADDBA remains enabled.
        let mesh_mac: MacAddr = [0x02, 0x11, 0x22, 0x33, 0x44, 0x01];
        let mut io2 = MockIo::new(12);
        let mut stack = new_stack(mesh_mac, ap_mac, &mut io2);
        add_auth_ap_client(&mut stack, 0, sta_mac);
        io2.tx.clear();
        io2.last_ba_rx_vif = None;

        let req_act = crate::frame::BlockAckAction::AddbaReq {
            dialog_token: 7,
            ba_param_set: crate::ampdu::encode_ba_param_set(false, true, 0, 32),
            timeout: 0,
            starting_seq_ctrl: crate::ampdu::encode_ssc(0),
        };
        let mut req_buf = [0u8; 64];
        let req_len = {
            let mut w = crate::frame::BufWriter::new(&mut req_buf);
            req_act.build(&mut w, ap_mac, sta_mac, ap_mac, 1).unwrap();
            w.len()
        };
        let meta = RxFrameMeta {
            rssi: -38,
            rate: 0,
            mcs: 7,
            sig_mode: 1,
            cwb: false,
            sgi: true,
            channel: 11,
            secondary_channel: 0,
            filter_match: 1,
            timestamp_us: 0,
            hw_crypto: RxCryptoStatus::None,
        };
        stack.on_rx_frame(&req_buf[..req_len], &meta, RxCryptoStatus::None, 5_000, &mut io2);
        assert_eq!(io2.last_ba_rx_vif, None);
        assert_eq!(stack.ap.stats.addba_rx, 0);
        let declined = io2.tx.iter().any(|p| {
            p.payload.len() >= 24 + 5
                && p.payload[0] == 0xD0
                && p.payload[24] == crate::frame::ACTION_CAT_BLOCK_ACK
                && p.payload[25] == crate::frame::ACTION_BA_ADDBA_RESP
                && u16::from_le_bytes([p.payload[27], p.payload[28]])
                    == crate::ampdu::BA_STATUS_DECLINED
        });
        assert!(declined, "expected AddbaResp with BA_STATUS_DECLINED (37)");
    }

    #[test]
    fn mesh_and_ap_beacons_are_staggered_by_51_2ms() {
        let mesh_mac: MacAddr = [0x02, 0x11, 0x22, 0x33, 0x44, 0x01];
        let ap_mac: MacAddr = [0x02, 0x11, 0x22, 0x33, 0x44, 0x02];
        let mut io = MockIo::new(77);
        let mut stack = new_stack(mesh_mac, ap_mac, &mut io);
        io.tx.clear();

        // MeshNode schedules its first beacon at start_us (1_000) + 50_000 = 51_000 us;
        // SoftAP is staggered +51_200 us after Mesh (102_200 us) so they never fire together.
        stack.tick(51_000, &mut io);
        let bcn_mesh: std::vec::Vec<MacAddr> = io
            .tx
            .iter()
            .filter(|p| !p.payload.is_empty() && p.payload[0] == 0x80)
            .map(|p| [p.payload[10], p.payload[11], p.payload[12], p.payload[13], p.payload[14], p.payload[15]])
            .collect();
        assert_eq!(bcn_mesh, vec![mesh_mac]);
        io.tx.clear();

        stack.tick(102_200, &mut io);
        let bcn_ap: std::vec::Vec<MacAddr> = io
            .tx
            .iter()
            .filter(|p| !p.payload.is_empty() && p.payload[0] == 0x80)
            .map(|p| [p.payload[10], p.payload[11], p.payload[12], p.payload[13], p.payload[14], p.payload[15]])
            .collect();
        assert_eq!(bcn_ap, vec![ap_mac]);
        io.tx.clear();

        // Next TBTT cycle preserves the 51.2 ms alternation (Mesh at 153_400 us, SoftAP at 204_600 us).
        stack.tick(153_400, &mut io);
        let bcn_mesh2: std::vec::Vec<MacAddr> = io
            .tx
            .iter()
            .filter(|p| !p.payload.is_empty() && p.payload[0] == 0x80)
            .map(|p| [p.payload[10], p.payload[11], p.payload[12], p.payload[13], p.payload[14], p.payload[15]])
            .collect();
        assert_eq!(bcn_mesh2, vec![mesh_mac]);
        io.tx.clear();

        stack.tick(204_600, &mut io);
        let bcn_ap2: std::vec::Vec<MacAddr> = io
            .tx
            .iter()
            .filter(|p| !p.payload.is_empty() && p.payload[0] == 0x80)
            .map(|p| [p.payload[10], p.payload[11], p.payload[12], p.payload[13], p.payload[14], p.payload[15]])
            .collect();
        assert_eq!(bcn_ap2, vec![ap_mac]);
    }
}
