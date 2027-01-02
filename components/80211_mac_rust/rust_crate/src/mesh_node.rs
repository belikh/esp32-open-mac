//! Top-level IEEE 802.11s mesh node coordinator and multi-node simulation tests (Milestone M4a).
//!
//! Pure `#![no_std]`, zero heap allocation, tying together `mesh_peering`,
//! `mesh_hwmp`, `mesh_fwd`, `PeerRateTable`, and `BaSessionTable`.

#![allow(dead_code)]

use core::marker::PhantomData;

use crate::ampdu::{
    decode_ba_param_set, decode_delba_param_set, decode_ssc, encode_ba_param_set, encode_ssc,
    send_compressed_bar_at, AmpduTickEvent, BaSessionTable, RxBaState, TxAmpduCollector,
    TxBaState, DEFAULT_BA_WIN_SIZE, HW_BA_RX_SCOREBOARD_WIN_SIZE, MAX_AMPDU_FRAME_LEN,
    TX_AMPDU_QUEUE_COUNT,
};
use crate::crypto::{ccmp_encrypt_frame, next_ccmp_pn};
use crate::ffi;
use crate::frame::{
    BlockAckAction, BufWriter, ControlFrame, MacHeader, ACTION_CAT_BLOCK_ACK,
    ACTION_CAT_MESH, ACTION_CAT_SELF_PROTECTED, ACTION_CAT_SPECTRUM_MGMT, ACTION_MESH_CSA,
    ACTION_MESH_HWMP_PATH_SEL, ACTION_MESH_PROXY_UPDATE, ACTION_MESH_PROXY_UPDATE_CONFIRM,
    FC_STYPE_ACTION, FC_TYPE_CTRL, FC_TYPE_DATA, FC_TYPE_MGMT, QOS_TID_MASK,
};
use crate::mesh_fwd::{MeshFwd, MeshFwdStats};
use crate::mesh_hwmp::{MeshHwmp, MeshHwmpStats, MeshRootMode};
use crate::mesh_peering::{
    phy_rate_to_01mbps, rx_meta_to_01mbps, MeshPeering, MeshPeeringConfig, MeshPeeringStats,
    MpmState, PeeringEvent, MESH_MAX_PEERS,
};
use crate::rate::{mgmt_rate, PeerRateTable, DEFAULT_LINK_FAIL_THRESHOLD};
use crate::sta::BaRxScratch;
use crate::types::{
    ChannelBandwidth, MacAddr, MacBackendIo, OpenMacConfig, RxCryptoStatus, RxFrameMeta,
    TxFrameRequest, TxOutcome, RS_CRYPTO_KEY_SLOT_NONE_U8, ZERO_MAC,
};

const DEFAULT_AMPDU_FLUSH_AGE_US: i64 = 2_000;
const MESH_ADDBA_ESTAB_GRACE_US: i64 = 25_000;
const MESH_ADDBA_RETRY_COOLDOWN_US: i64 = 1_500_000;
const MESH_ADDBA_MAX_ATTEMPTS: u8 = 5;

#[derive(Debug, Clone)]
pub struct MeshConfig {
    pub mesh_id: [u8; 32],
    pub mesh_id_len: usize,
    pub channel: u8,
    pub bandwidth: ChannelBandwidth,
    pub ht_enabled: bool,
    pub ampdu_enabled: bool,
    pub ampdu_rx_enabled: bool,
    pub hw_crypto_enabled: bool,
    pub hw_crypto_mesh_data: bool,
    pub sae_enabled: bool,
    pub h2e_enabled: bool,
    pub pmf_enabled: bool,
    pub pmf_required: bool,
    pub passphrase: [u8; 64],
    pub passphrase_len: usize,
    pub beacon_interval_tu: u16,
    pub root_mode: MeshRootMode,
    pub rann_interval_ms: u32,
    pub ba_win_size: u8,
    pub link_fail_threshold: u8,
    pub anti_clogging_enabled: bool,
}

impl Drop for MeshConfig {
    fn drop(&mut self) {
        ffi::zeroize_bytes(&mut self.passphrase);
    }
}

impl Default for MeshConfig {
    fn default() -> Self {
        Self {
            mesh_id: [0; 32],
            mesh_id_len: 0,
            channel: 1,
            bandwidth: ChannelBandwidth::Bw20,
            ht_enabled: true,
            ampdu_enabled: true,
            ampdu_rx_enabled: true,
            hw_crypto_enabled: true,
            hw_crypto_mesh_data: false,
            sae_enabled: true,
            h2e_enabled: true,
            pmf_enabled: true,
            pmf_required: false,
            passphrase: [0; 64],
            passphrase_len: 0,
            beacon_interval_tu: 100,
            root_mode: MeshRootMode::NonRoot,
            rann_interval_ms: 5000,
            ba_win_size: DEFAULT_BA_WIN_SIZE,
            link_fail_threshold: DEFAULT_LINK_FAIL_THRESHOLD,
            anti_clogging_enabled: false,
        }
    }
}

impl From<&OpenMacConfig> for MeshConfig {
    fn from(c: &OpenMacConfig) -> Self {
        Self {
            mesh_id: c.mesh_id,
            mesh_id_len: c.mesh_id_len.min(32),
            channel: c.channel.clamp(1, 13),
            bandwidth: c.bandwidth,
            ht_enabled: c.ht_enabled,
            ampdu_enabled: c.ampdu_enabled,
            ampdu_rx_enabled: true,
            hw_crypto_enabled: c.hw_crypto_enabled,
            hw_crypto_mesh_data: false,
            sae_enabled: c.mesh_sae_enable,
            h2e_enabled: c.mesh_h2e_enable,
            pmf_enabled: c.mesh_pmf_enable,
            pmf_required: false,
            passphrase: c.mesh_passphrase,
            passphrase_len: c.mesh_passphrase_len.min(64),
            beacon_interval_tu: if c.mesh_beacon_interval_tu == 0 {
                100
            } else {
                c.mesh_beacon_interval_tu
            },
            root_mode: if c.mesh_is_root {
                MeshRootMode::RannRoot
            } else {
                MeshRootMode::NonRoot
            },
            rann_interval_ms: 5000,
            ba_win_size: DEFAULT_BA_WIN_SIZE,
            link_fail_threshold: DEFAULT_LINK_FAIL_THRESHOLD,
            anti_clogging_enabled: false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MeshNodeStats {
    pub estab_peers: u8,
    pub channel: u8,
    pub bandwidth: u8,
    pub peering: MeshPeeringStats,
    pub hwmp: MeshHwmpStats,
    pub fwd: MeshFwdStats,
    pub tx_csa_muted: u32,
    pub addba_tx: u32,
    pub addba_rx: u32,
    pub ba_rx_reordered: u32,
}

struct NoopInitIo;

impl MacBackendIo for NoopInitIo {
    fn now_us(&self) -> i64 { 0 }
    fn fill_random(&mut self, out: &mut [u8]) -> Result<(), ()> {
        let rc = unsafe { ffi::sys::rs_crypto_fill_random(out.as_mut_ptr(), out.len()) };
        if rc == 0 { Ok(()) } else { Err(()) }
    }
    fn tx_80211(&mut self, _: TxFrameRequest<'_>) -> Result<(), ()> { Err(()) }
    fn tx_ampdu_batch(&mut self, _: &[TxFrameRequest<'_>], _: u8, _: u8, _: u8, _: u32, _: usize) -> Result<(), ()> { Err(()) }
    fn rx_to_netif(&mut self, _: ffi::sys::rs_mac_interface_type_t, _: &[u8]) -> Result<(), ()> { Err(()) }
    fn mark_iface_up(&mut self, _: ffi::sys::rs_mac_interface_type_t) {}
    fn mark_iface_down(&mut self, _: ffi::sys::rs_mac_interface_type_t) {}
    fn change_channel_ex(&mut self, _: u8, _: ChannelBandwidth) {}
    fn set_operating_mode(&mut self, _: crate::types::OperatingMode) {}
    fn filters_set_scanning(&mut self, _: u8, _: &MacAddr) {}
    fn filters_set_client(&mut self, _: u8, _: &MacAddr, _: &MacAddr) {}
    fn filters_set_ap(&mut self, _: u8, _: &MacAddr) {}
    fn filters_set_mesh(&mut self, _: u8, _: &MacAddr) {}
    fn hw_crypto_set_key(&mut self, _: u8, _: &MacAddr, _: crate::types::KeyCipher, _: &[u8; 16], _: bool) -> bool { false }
    fn hw_crypto_clear_key(&mut self, _: u8) {}
    fn hw_ba_rx_setup(&mut self, _: &MacAddr, _: u8, _: u16, _: u8) -> bool { false }
    fn hw_ba_rx_teardown(&mut self, _: &MacAddr, _: u8) {}
    fn get_iface_mac(&self, _: ffi::sys::rs_mac_interface_type_t) -> MacAddr { ZERO_MAC }
    fn post_wifi_event(&mut self, _: i32, _: &[u8]) {}
    fn notify_coex_tbtt(&mut self) {}
    fn log(&self, _: u8, _: &str, _: &str) {}
}

#[repr(C)]
pub struct MeshNode<IO: MacBackendIo> {
    pub peering: MeshPeering,
    pub hwmp: MeshHwmp,
    pub fwd: MeshFwd,
    pub rates: PeerRateTable,
    pub ba: BaSessionTable,
    pub ampdu_tx: TxAmpduCollector,
    ba_scratch: BaRxScratch,
    cfg: MeshConfig,
    own_mac: MacAddr,
    prev_estab_count: u8,
    next_beacon_us: i64,
    last_addba_attempt_us: [i64; MESH_MAX_PEERS],
    addba_attempts: [u8; MESH_MAX_PEERS],
    pending_ampdu_bar: [bool; MESH_MAX_PEERS],
    tx_csa_muted: u32,
    addba_tx: u32,
    addba_rx: u32,
    ba_rx_reordered: u32,
    _io: PhantomData<IO>,
}

impl<IO: MacBackendIo> MeshNode<IO> {
    /// Returns a zero-initialised `MeshNode` suitable for static placement in `#![no_std]` RAM.
    pub const fn empty() -> Self {
        Self {
            peering: MeshPeering::empty(),
            hwmp: MeshHwmp::empty(),
            fwd: MeshFwd::empty(),
            rates: PeerRateTable::new(),
            ba: BaSessionTable::new(),
            ampdu_tx: TxAmpduCollector::new(),
            ba_scratch: BaRxScratch::zeroed(),
            cfg: MeshConfig {
                mesh_id: [0; 32],
                mesh_id_len: 0,
                channel: 1,
                bandwidth: ChannelBandwidth::Bw20,
                ht_enabled: true,
                ampdu_enabled: true,
                ampdu_rx_enabled: true,
                hw_crypto_enabled: true,
                hw_crypto_mesh_data: false,
                sae_enabled: true,
                h2e_enabled: true,
                pmf_enabled: true,
                pmf_required: false,
                passphrase: [0; 64],
                passphrase_len: 0,
                beacon_interval_tu: 100,
                root_mode: MeshRootMode::NonRoot,
                rann_interval_ms: 5000,
                ba_win_size: DEFAULT_BA_WIN_SIZE,
                link_fail_threshold: DEFAULT_LINK_FAIL_THRESHOLD,
                anti_clogging_enabled: false,
            },
            own_mac: ZERO_MAC,
            prev_estab_count: 0,
            next_beacon_us: 0,
            last_addba_attempt_us: [0; MESH_MAX_PEERS],
            addba_attempts: [0; MESH_MAX_PEERS],
            pending_ampdu_bar: [false; MESH_MAX_PEERS],
            tx_csa_muted: 0,
            addba_tx: 0,
            addba_rx: 0,
            ba_rx_reordered: 0,
            _io: PhantomData,
        }
    }

    pub fn new(cfg: MeshConfig, own_mac: MacAddr) -> Self {
        let mut node = Self::empty();
        let mut noop = NoopInitIo;
        let _ = node.init_inner(cfg, own_mac, 0, &mut noop);
        node
    }

    pub fn own_mac(&self) -> MacAddr {
        self.own_mac
    }

    pub fn channel(&self) -> u8 {
        self.peering.cfg.channel
    }

    pub fn bandwidth(&self) -> ChannelBandwidth {
        self.peering.cfg.bandwidth
    }

    pub fn announce_local_proxy<B: MacBackendIo>(
        &mut self,
        ext_mac: &MacAddr,
        now_us: i64,
        io: &mut B,
    ) {
        if self.fwd.learn_local_proxy(ext_mac, now_us) {
            let _ = self
                .fwd
                .send_pxu(&mut self.peering, ext_mac, false, io);
        }
    }

    pub fn init(
        &mut self,
        cfg: MeshConfig,
        own_mac: MacAddr,
        now_us: i64,
        io: &mut IO,
    ) -> bool {
        self.init_inner(cfg, own_mac, now_us, io)
    }

    fn init_inner<InitIo: MacBackendIo>(
        &mut self,
        cfg: MeshConfig,
        own_mac: MacAddr,
        now_us: i64,
        io: &mut InitIo,
    ) -> bool {
        self.own_mac = own_mac;
        self.prev_estab_count = 0;
        self.last_addba_attempt_us = [0; MESH_MAX_PEERS];
        self.addba_attempts = [0; MESH_MAX_PEERS];
        self.pending_ampdu_bar = [false; MESH_MAX_PEERS];
        self.tx_csa_muted = 0;
        self.addba_tx = 0;
        self.addba_rx = 0;
        self.ba_rx_reordered = 0;

        let pcfg = MeshPeeringConfig {
            own_mac,
            mesh_id: cfg.mesh_id,
            mesh_id_len: cfg.mesh_id_len,
            channel: cfg.channel,
            bandwidth: cfg.bandwidth,
            ht_enabled: cfg.ht_enabled,
            ampdu_enabled: cfg.ampdu_enabled,
            beacon_interval_tu: cfg.beacon_interval_tu,
            sae_enabled: cfg.sae_enabled,
            h2e_enabled: cfg.h2e_enabled,
            pmf_enabled: cfg.pmf_enabled,
            pmf_required: cfg.pmf_required,
            passphrase: cfg.passphrase,
            passphrase_len: cfg.passphrase_len,
            anti_clogging_enabled: cfg.anti_clogging_enabled,
            accepting_peerings: true,
        };
        if !self.peering.init(pcfg, now_us, io) {
            return false;
        }
        self.hwmp.init(cfg.root_mode, cfg.rann_interval_ms, now_us);
        self.fwd.init(cfg.hw_crypto_mesh_data);
        self.rates.clear();
        self.rates.set_link_fail_threshold(cfg.link_fail_threshold);
        self.ba.clear();
        self.ampdu_tx.clear();
        self.next_beacon_us = now_us.saturating_add(50_000);
        self.cfg = cfg;
        io.change_channel_ex(self.peering.channel(), self.peering.bandwidth());
        io.filters_set_mesh(0, &own_mac);
        true
    }

    /// Transmits a unicast robust management frame (such as Category 3 Block Ack
    /// `ADDBA Request`, `ADDBA Response`, or `DELBA`) protected with pairwise
    /// `peer.mtk` CCMP-128 whenever SAE mesh security is enabled, or in the
    /// clear on an open (`!sae_enabled`) mesh.
    ///
    /// Per IEEE 802.11-2020 §9.6.1.11 Table 9-51 & §12.6.1, Category 3 (`Block Ack`)
    /// is a Robust Management Frame (`WLAN_CATEGORY_BACK`), and SAE mesh peers
    /// (`hostap` `WPA_STA_MFP` / `mac80211` `WLAN_STA_MFP`) require pairwise MTK
    /// CCMP protection on unicast robust management frames even when the peer's
    /// RSN IE leaves group-mgmt `MFPC = 0` (`peer.pmf_active == false`).
    fn send_protected_or_open_mgmt<B: MacBackendIo>(
        &mut self,
        peer_mac: MacAddr,
        plain_frame: &[u8],
        io: &mut B,
    ) -> bool {
        if plain_frame.len() < 24 {
            return false;
        }
        let rate_dec = mgmt_rate();
        if self.cfg.sae_enabled {
            let Some(peer) = self.peering.find_peer_mut(&peer_mac) else {
                return false;
            };
            if peer.mpm_state != MpmState::Estab || !peer.has_mtk {
                return false;
            }
            let Some(pn) = next_ccmp_pn(&mut peer.mgmt_tx_pn) else {
                return false;
            };
            let mut enc = [0u8; 128];
            let Ok(enc_len) = ccmp_encrypt_frame(
                &peer.mtk,
                pn,
                0,
                &plain_frame[..24],
                &plain_frame[24..],
                &mut enc,
            ) else {
                return false;
            };
            io.tx_80211(TxFrameRequest {
                payload: &enc[..enc_len],
                rate: rate_dec.phy_rate,
                flags: ffi::sys::RS_TX_FLAG_NONE as u8,
                crypto_key_slot: RS_CRYPTO_KEY_SLOT_NONE_U8,
                tid: 0,
                tx_retries_limit: 7,
                tx_ctx: 0,
            })
            .is_ok()
        } else {
            io.tx_80211(TxFrameRequest {
                payload: plain_frame,
                rate: rate_dec.phy_rate,
                flags: ffi::sys::RS_TX_FLAG_NONE as u8,
                crypto_key_slot: RS_CRYPTO_KEY_SLOT_NONE_U8,
                tid: 0,
                tx_retries_limit: 7,
                tx_ctx: 0,
            })
            .is_ok()
        }
    }

    fn handle_ba_action<B: MacBackendIo>(
        &mut self,
        hdr: &MacHeader,
        body: &[u8],
        now_us: i64,
        io: &mut B,
    ) {
        if !self.peering.is_estab(&hdr.addr2) {
            return;
        }
        let Ok(act) = BlockAckAction::parse_body(body) else {
            return;
        };
        match act {
            BlockAckAction::AddbaReq {
                dialog_token,
                ba_param_set,
                timeout,
                starting_seq_ctrl,
            } => {
                let (_, immediate_ba, tid, win_size) = decode_ba_param_set(ba_param_set);
                if !self.cfg.ampdu_enabled || !self.cfg.ampdu_rx_enabled {
                    // Decline incoming ADDBA when RX A-MPDU aggregation is disabled so the
                    // mesh peer uses HT single-MPDU SIFS Auto-ACK without arming HW RX BA.
                    let seq = self.peering.next_seq_num();
                    let resp_act = BlockAckAction::AddbaResp {
                        dialog_token,
                        status_code: crate::ampdu::BA_STATUS_DECLINED,
                        ba_param_set: encode_ba_param_set(false, immediate_ba, tid, 0),
                        timeout: 0,
                    };
                    let mut plain = [0u8; 64];
                    let len = {
                        let mut w = BufWriter::new(&mut plain);
                        if resp_act
                            .build(&mut w, hdr.addr2, self.own_mac, self.own_mac, seq)
                            .is_err()
                        {
                            return;
                        }
                        w.len()
                    };
                    let _ = self.send_protected_or_open_mgmt(hdr.addr2, &plain[..len], io);
                    return;
                }
                let ssn = decode_ssc(starting_seq_ctrl);
                let resp = self.ba.handle_addba_request(
                    hdr.addr2,
                    tid,
                    dialog_token,
                    ssn,
                    win_size,
                    timeout,
                    now_us,
                );
                if resp.should_setup_hw {
                    let _ = io.hw_ba_rx_setup_vif(0, &hdr.addr2, resp.tid, ssn, resp.win_size);
                }
                self.addba_rx = self.addba_rx.saturating_add(1);

                let seq = self.peering.next_seq_num();
                let resp_act = BlockAckAction::AddbaResp {
                    dialog_token: resp.dialog_token,
                    status_code: resp.status_code,
                    ba_param_set: encode_ba_param_set(
                        resp.amsdu_supported,
                        resp.immediate_ba,
                        resp.tid,
                        resp.win_size,
                    ),
                    timeout: resp.timeout_tu,
                };
                let mut plain = [0u8; 64];
                let len = {
                    let mut w = BufWriter::new(&mut plain);
                    if resp_act
                        .build(&mut w, hdr.addr2, self.own_mac, self.own_mac, seq)
                        .is_err()
                    {
                        return;
                    }
                    w.len()
                };
                let _ = self.send_protected_or_open_mgmt(hdr.addr2, &plain[..len], io);
            }
            BlockAckAction::AddbaResp {
                dialog_token,
                status_code,
                ba_param_set,
                timeout,
            } => {
                if !self.cfg.ampdu_enabled {
                    return;
                }
                let (_, _, tid, win_size) = decode_ba_param_set(ba_param_set);
                let ok = self.ba.handle_addba_response(
                    &hdr.addr2,
                    tid,
                    dialog_token,
                    status_code,
                    win_size,
                    timeout,
                    now_us,
                );
                if ok {
                    if let Some(p_idx) = self.find_peer_slot_idx(&hdr.addr2) {
                        self.addba_attempts[p_idx] = 0;
                    }
                }
            }
            BlockAckAction::Delba {
                delba_param_set, ..
            } => {
                let (is_initiator, tid) = decode_delba_param_set(delba_param_set);
                if self.ba.handle_delba_rx(&hdr.addr2, tid, is_initiator) && is_initiator {
                    io.hw_ba_rx_teardown(&hdr.addr2, tid);
                }
            }
        }
    }

    #[inline]
    fn find_peer_slot_idx(&self, peer_mac: &MacAddr) -> Option<usize> {
        self.peering
            .peers
            .iter()
            .position(|p| p.in_use && p.mac == *peer_mac)
    }

    /// Initiates or retries TX `ADDBA Request` for `(peer_mac, tid=0)` when eligible:
    /// - Rolls `AddbaSent -> Idle` back immediately if Slot-0 management TX fails
    ///   (e.g. colliding with an in-flight `ACTION_PEERING_CONFIRM`).
    /// - Enforces `>= 25 ms` post-`Estab` grace on retries and a `1.5 s` retry cooldown
    ///   (including recovering from an early `Disabled` decline during peer `CNF_RCVD -> ESTAB`).
    fn try_initiate_peer_addba<B: MacBackendIo>(
        &mut self,
        peer_mac: MacAddr,
        respect_estab_grace: bool,
        now_us: i64,
        io: &mut B,
    ) -> bool {
        if !self.cfg.ht_enabled || !self.cfg.ampdu_enabled || self.peering.is_data_tx_muted() {
            return false;
        }
        let Some(p_idx) = self.find_peer_slot_idx(&peer_mac) else {
            return false;
        };
        let peer = &self.peering.peers[p_idx];
        if peer.mpm_state != MpmState::Estab || !peer.rate_caps.ht_capable {
            return false;
        }
        if respect_estab_grace
            && now_us.saturating_sub(peer.state_enter_us) < MESH_ADDBA_ESTAB_GRACE_US
        {
            return false;
        }
        if self.addba_attempts[p_idx] >= MESH_ADDBA_MAX_ATTEMPTS {
            return false;
        }
        if self.last_addba_attempt_us[p_idx] != 0
            && now_us.saturating_sub(self.last_addba_attempt_us[p_idx])
                < MESH_ADDBA_RETRY_COOLDOWN_US
        {
            return false;
        }

        let st = self.ba.tx_state(&peer_mac, 0);
        if st == TxBaState::Disabled {
            let _ = self.ba.reset_disabled_tx(&peer_mac, 0);
        } else if st != TxBaState::Idle {
            return false;
        }

        let Some(req) = self
            .ba
            .initiate_addba(peer_mac, 0, self.cfg.ba_win_size, 0, now_us)
        else {
            return false;
        };
        let seq = self.peering.next_seq_num();
        let addba = BlockAckAction::AddbaReq {
            dialog_token: req.dialog_token,
            ba_param_set: encode_ba_param_set(
                req.amsdu_supported,
                req.immediate_ba,
                req.tid,
                req.win_size,
            ),
            timeout: req.timeout_tu,
            starting_seq_ctrl: encode_ssc(req.ssn),
        };
        let mut plain = [0u8; 64];
        let Ok(len) = ({
            let mut w = BufWriter::new(&mut plain);
            addba
                .build(&mut w, peer_mac, self.own_mac, self.own_mac, seq)
                .map(|()| w.len())
        }) else {
            let _ = self.ba.cancel_addba_tx(&peer_mac, 0);
            return false;
        };
        if self.send_protected_or_open_mgmt(peer_mac, &plain[..len], io) {
            self.last_addba_attempt_us[p_idx] = now_us.max(1);
            self.addba_attempts[p_idx] = self.addba_attempts[p_idx].saturating_add(1);
            self.addba_tx = self.addba_tx.saturating_add(1);
            true
        } else {
            // Slot 0 was busy (e.g. MPM Confirm still transmitting): roll back
            // `AddbaSent -> Idle` without starting the 1.5 s cooldown so the
            // next data frame / tick (>= 25 ms post-Estab) sends ADDBA cleanly.
            let _ = self.ba.cancel_addba_tx(&peer_mac, 0);
            false
        }
    }

    pub(crate) fn stage_pending_ampdu_bars(&mut self) {
        for idx in 0..MESH_MAX_PEERS {
            if self.pending_ampdu_bar[idx] {
                self.pending_ampdu_bar[idx] = false;
                if self.peering.peers[idx].in_use
                    && self.peering.peers[idx].mpm_state == MpmState::Estab
                {
                    let mac = self.peering.peers[idx].mac;
                    self.ba
                        .record_pending_bars_for_established_tx(&mac, &mut self.ampdu_tx);
                }
            }
        }
    }

    pub(crate) fn drain_ready_pending_bars<B: MacBackendIo>(&mut self, io: &mut B) {
        let mut deferred = [(ZERO_MAC, 0u8, None); TX_AMPDU_QUEUE_COUNT];
        let mut def_cnt = 0usize;
        while let Some((peer, bar_tid, ssn_opt)) = self.ampdu_tx.pop_pending_bar_with_ssn() {
            let has_queued = io.has_queued_tx_for_ra(&peer)
                || (ssn_opt.is_none() && self.ampdu_tx.queued_count(&peer, bar_tid) > 0);
            if has_queued {
                if def_cnt < deferred.len() {
                    deferred[def_cnt] = (peer, bar_tid, ssn_opt);
                    def_cnt += 1;
                }
            } else {
                let _ = send_compressed_bar_at(
                    &self.ba,
                    peer,
                    self.own_mac,
                    bar_tid,
                    ssn_opt,
                    io,
                );
            }
        }
        for &(peer, bar_tid, ssn_opt) in deferred.iter().take(def_cnt) {
            if let Some(ssn) = ssn_opt {
                self.ampdu_tx.record_pending_bar_at(peer, bar_tid, ssn);
            } else {
                self.ampdu_tx.record_pending_bar(peer, bar_tid);
            }
        }
    }

    pub(crate) fn on_shared_tx_slot_freed<B: MacBackendIo>(&mut self, now_us: i64, io: &mut B) {
        if self.peering.is_data_tx_muted() {
            return;
        }
        self.stage_pending_ampdu_bars();
        let _ = self
            .ampdu_tx
            .flush_ready_on_tx_complete(now_us, DEFAULT_AMPDU_FLUSH_AGE_US, io);
        let _ = self.fwd.drain_tx_backlog(
            &mut self.peering,
            &mut self.rates,
            &mut self.ba,
            &mut self.ampdu_tx,
            now_us,
            io,
        );
    }

    fn process_peering_events<B: MacBackendIo>(&mut self, now_us: i64, io: &mut B) {
        let local_ht40 = self.cfg.ht_enabled && self.cfg.bandwidth != ChannelBandwidth::Bw20;
        while let Some(ev) = self.peering.events.pop() {
            match ev {
                PeeringEvent::PeerEstablished {
                    peer_mac,
                    rate_caps,
                    rssi,
                } => {
                    if let Some(p_idx) = self.find_peer_slot_idx(&peer_mac) {
                        self.last_addba_attempt_us[p_idx] = 0;
                        self.addba_attempts[p_idx] = 0;
                        self.pending_ampdu_bar[p_idx] = false;
                    }
                    self.peering.seed_peer_metric_from_rssi(&peer_mac, rssi);
                    self.rates
                        .upsert_peer(&peer_mac, rate_caps, rssi, local_ht40, now_us);
                    self.hwmp.on_peer_estab(&peer_mac);
                    self.fwd
                        .on_peer_estab(&self.peering, &peer_mac, self.cfg.hw_crypto_enabled, io);

                    let _ = self.try_initiate_peer_addba(peer_mac, false, now_us, io);
                }
                PeeringEvent::PeerLost { peer_mac } => {
                    for idx in 0..MESH_MAX_PEERS {
                        if !self.peering.peers[idx].in_use
                            || self.peering.peers[idx].mac == peer_mac
                        {
                            self.last_addba_attempt_us[idx] = 0;
                            self.addba_attempts[idx] = 0;
                            self.pending_ampdu_bar[idx] = false;
                        }
                    }
                    self.hwmp.on_peer_lost(&mut self.peering, &peer_mac, io);
                    self.fwd.on_peer_lost(&peer_mac, io);
                    if self.peering.estab_count() == 0 {
                        self.fwd.clear_own_mgtk_hw_key(io);
                    }
                    self.rates.remove_peer(&peer_mac);
                    self.ba.remove_peer(&peer_mac);
                    self.ampdu_tx.remove_peer(&peer_mac);
                }
                PeeringEvent::ChannelSwitched {
                    channel,
                    bandwidth,
                } => {
                    self.cfg.channel = channel;
                    self.cfg.bandwidth = bandwidth;
                }
            }
        }

        let estab = self.peering.estab_count();
        if self.prev_estab_count == 0 && estab > 0 {
            io.mark_iface_up(ffi::sys::rs_mac_interface_type_t::MESH_1_MAC_INTERFACE_TYPE);
        } else if self.prev_estab_count > 0 && estab == 0 {
            io.mark_iface_down(ffi::sys::rs_mac_interface_type_t::MESH_1_MAC_INTERFACE_TYPE);
        }
        self.prev_estab_count = estab;
    }

    fn drain_hwmp_pending<B: MacBackendIo>(&mut self, now_us: i64, io: &mut B) {
        let peering = &mut self.peering;
        let hwmp = &mut self.hwmp;
        let fwd = &mut self.fwd;
        let rates = &mut self.rates;
        let ba = &mut self.ba;
        let ampdu_tx = &mut self.ampdu_tx;

        hwmp.drain_ready_pending(now_us, |pkt, next_hop| {
            let _ = fwd.send_flushed_packet(
                pkt,
                next_hop,
                peering,
                rates,
                ba,
                ampdu_tx,
                now_us,
                io,
            );
        });
    }

    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    fn rx_data_ba_reorder<B: MacBackendIo>(
        &mut self,
        ta: &MacAddr,
        tid: u8,
        seq_num: u16,
        frame: &[u8],
        hw_crypto_status: RxCryptoStatus,
        now_us: i64,
        io: &mut B,
    ) {
        self.ba_scratch.tagged[0] = match hw_crypto_status {
            RxCryptoStatus::HwOk => 1,
            RxCryptoStatus::HwKeyMiss => 2,
            _ => 0,
        };
        self.ba_scratch.tagged[1..1 + frame.len()].copy_from_slice(frame);

        let mut out_cnt = 0usize;
        {
            let scratch = &mut self.ba_scratch;
            let _ = self.ba.receive_mpdu(
                ta,
                tid,
                seq_num,
                &scratch.tagged[..1 + frame.len()],
                now_us,
                |_seq, mpdu| {
                    if out_cnt < scratch.mpdus.len() && mpdu.len() <= MAX_AMPDU_FRAME_LEN {
                        scratch.mpdus[out_cnt].0[..mpdu.len()].copy_from_slice(mpdu);
                        scratch.mpdus[out_cnt].1 = mpdu.len() as u16;
                        out_cnt += 1;
                    }
                },
            );
        }
        for idx in 0..out_cnt {
            let mlen = self.ba_scratch.mpdus[idx].1 as usize;
            if mlen > 1 {
                let st = match self.ba_scratch.mpdus[idx].0[0] {
                    1 => RxCryptoStatus::HwOk,
                    2 => RxCryptoStatus::HwKeyMiss,
                    _ => RxCryptoStatus::None,
                };
                self.fwd.rx_data_frame(
                    &mut self.peering,
                    &mut self.hwmp,
                    &mut self.rates,
                    Some(&mut self.ba),
                    &mut self.ampdu_tx,
                    &self.ba_scratch.mpdus[idx].0[1..mlen],
                    st,
                    now_us,
                    io,
                );
                self.ba_rx_reordered = self.ba_rx_reordered.saturating_add(1);
            }
        }
    }

    pub fn on_rx_frame<B: MacBackendIo>(
        &mut self,
        frame: &[u8],
        rx_ctrl: &RxFrameMeta,
        hw_crypto_status: RxCryptoStatus,
        now_us: i64,
        io: &mut B,
    ) {
        if frame.len() < 16 {
            return;
        }
        let fc = u16::from_le_bytes([frame[0], frame[1]]);
        let ftype = ((fc >> 2) & 0x03) as u8;

        if ftype == FC_TYPE_CTRL {
            let Ok(ctrl) = ControlFrame::parse(frame) else {
                return;
            };
            match ctrl {
                ControlFrame::BlockAckReq { ra, ta, .. } if ra == self.own_mac => {
                    let tid = ctrl.tid();
                    let ssn = ctrl.starting_seq_num();
                    let mut out_cnt = 0usize;
                    let ba_res = {
                        let scratch = &mut self.ba_scratch;
                        self.ba.handle_bar(&ta, tid, ssn, now_us, |_seq, mpdu| {
                            if out_cnt < scratch.mpdus.len() && mpdu.len() <= MAX_AMPDU_FRAME_LEN {
                                scratch.mpdus[out_cnt].0[..mpdu.len()].copy_from_slice(mpdu);
                                scratch.mpdus[out_cnt].1 = mpdu.len() as u16;
                                out_cnt += 1;
                            }
                        })
                    };
                    for idx in 0..out_cnt {
                        let mlen = self.ba_scratch.mpdus[idx].1 as usize;
                        if mlen > 1 {
                            let st = match self.ba_scratch.mpdus[idx].0[0] {
                                1 => RxCryptoStatus::HwOk,
                                2 => RxCryptoStatus::HwKeyMiss,
                                _ => RxCryptoStatus::None,
                            };
                            self.fwd.rx_data_frame(
                                &mut self.peering,
                                &mut self.hwmp,
                                &mut self.rates,
                                Some(&mut self.ba),
                                &mut self.ampdu_tx,
                                &self.ba_scratch.mpdus[idx].0[1..mlen],
                                st,
                                now_us,
                                io,
                            );
                        }
                    }
                    if let Some((ba_params, delivered)) = ba_res {
                        self.ba_rx_reordered =
                            self.ba_rx_reordered.saturating_add(delivered as u32);
                        if self.cfg.ampdu_enabled {
                            self.ba.drain_peer_rx_hw_resync(&ta, |tid, new_ssn| {
                                let _ = io.hw_ba_rx_setup_vif(
                                    0,
                                    &ta,
                                    tid,
                                    new_ssn,
                                    HW_BA_RX_SCOREBOARD_WIN_SIZE,
                                );
                            });
                        } else {
                            self.ba.clear_peer_rx_hw_resync(&ta);
                        }
                        let resp = ControlFrame::compressed_ba(
                            ta,
                            self.own_mac,
                            ba_params.tid,
                            ba_params.ssn,
                            ba_params.bitmap.to_le_bytes(),
                        );
                        let mut buf = [0u8; 32];
                        if let Ok(len) = {
                            let mut w = BufWriter::new(&mut buf);
                            resp.write(&mut w).map(|()| w.len())
                        } {
                            let _ = io.tx_80211(TxFrameRequest {
                                payload: &buf[..len],
                                rate: mgmt_rate().phy_rate,
                                flags: ffi::sys::RS_TX_FLAG_NO_ACK as u8,
                                crypto_key_slot: RS_CRYPTO_KEY_SLOT_NONE_U8,
                                tid: 0,
                                tx_retries_limit: 1,
                                tx_ctx: 0,
                            });
                        }
                    }
                }
                ControlFrame::BlockAck { ra, ta, bitmap, .. } if ra == self.own_mac => {
                    let tid = ctrl.tid();
                    let ssn = ctrl.starting_seq_num();
                    let _ = self.ba.process_tx_ba_bitmap(
                        &ta,
                        tid,
                        ssn,
                        u64::from_le_bytes(bitmap),
                        now_us,
                    );
                }
                _ => {}
            }
            return;
        }

        if frame.len() < 24 {
            return;
        }

        let Ok((hdr, hdr_len)) = MacHeader::parse(frame) else {
            return;
        };

        if ftype == FC_TYPE_DATA {
            if hw_crypto_status == RxCryptoStatus::HwMicErr {
                self.fwd.stats.rx_decrypt_errors =
                    self.fwd.stats.rx_decrypt_errors.saturating_add(1);
                return;
            }
            let tid = hdr.qos_ctrl.map_or(0, |q| (q & QOS_TID_MASK) as u8);
            let is_mcast = (hdr.addr1[0] & 0x01) != 0;
            self.rates.update_rx_rssi(&hdr.addr2, rx_ctrl.rssi, now_us);
            if !is_mcast {
                self.peering
                    .update_peer_metric(&hdr.addr2, rx_meta_to_01mbps(rx_ctrl), 0);
            }
            if !is_mcast
                && hdr.addr1 == self.own_mac
                && hdr.qos_ctrl.is_some()
                && self.ba.rx_state(&hdr.addr2, tid) == RxBaState::Established
                && 1 + frame.len() <= MAX_AMPDU_FRAME_LEN
            {
                self.rx_data_ba_reorder(
                    &hdr.addr2,
                    tid,
                    hdr.seq_num,
                    frame,
                    hw_crypto_status,
                    now_us,
                    io,
                );
            } else {
                self.fwd.rx_data_frame(
                    &mut self.peering,
                    &mut self.hwmp,
                    &mut self.rates,
                    Some(&mut self.ba),
                    &mut self.ampdu_tx,
                    frame,
                    hw_crypto_status,
                    now_us,
                    io,
                );
            }
            self.drain_hwmp_pending(now_us, io);
            return;
        }

        if ftype != FC_TYPE_MGMT {
            return;
        }

        if hdr.subtype == FC_STYPE_ACTION {
            if hdr.protected_frame {
                let mut plain_buf = [0u8; 512];
                let Some((mut dec_hdr, _hlen, body)) =
                    self.peering.decrypt_mgmt(frame, &mut plain_buf)
                else {
                    return;
                };
                if body.len() < 2 {
                    return;
                }
                match body[0] {
                    ACTION_CAT_MESH => match body[1] {
                        ACTION_MESH_HWMP_PATH_SEL => {
                            self.hwmp
                                .rx_action_body(&mut self.peering, &dec_hdr, body, now_us, io);
                        }
                        ACTION_MESH_PROXY_UPDATE | ACTION_MESH_PROXY_UPDATE_CONFIRM => {
                            self.fwd
                                .rx_action_body(&mut self.peering, &dec_hdr, body, now_us, io);
                        }
                        ACTION_MESH_CSA => {
                            self.peering
                                .handle_csa_action(&dec_hdr, true, body, now_us, io);
                        }
                        _ => {}
                    },
                    ACTION_CAT_SELF_PROTECTED => {
                        dec_hdr.protected_frame = false;
                        self.peering
                            .handle_self_prot_action(&dec_hdr, body, now_us, io);
                    }
                    ACTION_CAT_BLOCK_ACK => {
                        self.handle_ba_action(&dec_hdr, body, now_us, io);
                    }
                    ACTION_CAT_SPECTRUM_MGMT => {
                        self.peering
                            .handle_csa_action(&dec_hdr, false, body, now_us, io);
                    }
                    _ => {}
                }
            } else {
                let body = &frame[hdr_len..];
                if body.len() < 2 {
                    return;
                }
                match body[0] {
                    ACTION_CAT_MESH => {
                        if self.cfg.sae_enabled {
                            self.hwmp.stats.pmf_errors =
                                self.hwmp.stats.pmf_errors.saturating_add(1);
                            return;
                        }
                        match body[1] {
                            ACTION_MESH_HWMP_PATH_SEL => {
                                self.hwmp
                                    .rx_action_body(&mut self.peering, &hdr, body, now_us, io);
                            }
                            ACTION_MESH_PROXY_UPDATE | ACTION_MESH_PROXY_UPDATE_CONFIRM => {
                                self.fwd
                                    .rx_action_body(&mut self.peering, &hdr, body, now_us, io);
                            }
                            ACTION_MESH_CSA => {
                                self.peering
                                    .handle_csa_action(&hdr, true, body, now_us, io);
                            }
                            _ => {}
                        }
                    }
                    ACTION_CAT_SELF_PROTECTED => {
                        self.peering
                            .rx_mgmt_frame(&hdr, hdr_len, frame, body, rx_ctrl, now_us, io);
                    }
                    ACTION_CAT_SPECTRUM_MGMT => {
                        if self.cfg.sae_enabled {
                            self.hwmp.stats.pmf_errors =
                                self.hwmp.stats.pmf_errors.saturating_add(1);
                            return;
                        }
                        self.peering
                            .rx_mgmt_frame(&hdr, hdr_len, frame, body, rx_ctrl, now_us, io);
                    }
                    ACTION_CAT_BLOCK_ACK => {
                        if self.cfg.sae_enabled {
                            self.hwmp.stats.pmf_errors =
                                self.hwmp.stats.pmf_errors.saturating_add(1);
                            return;
                        }
                        self.handle_ba_action(&hdr, body, now_us, io);
                    }
                    _ => {}
                }
            }
        } else {
            self.peering.rx_mgmt_frame(
                &hdr,
                hdr_len,
                frame,
                &frame[hdr_len..],
                rx_ctrl,
                now_us,
                io,
            );
            if matches!(
                hdr.subtype,
                crate::frame::FC_STYPE_BEACON | crate::frame::FC_STYPE_PROBE_RESP
            ) {
                if let Some(p) = self.peering.find_peer(&hdr.addr2) {
                    if p.mpm_state == MpmState::Estab {
                        let local_ht40 =
                            self.cfg.ht_enabled && self.cfg.bandwidth != ChannelBandwidth::Bw20;
                        self.rates.upsert_peer(
                            &hdr.addr2,
                            p.rate_caps,
                            rx_ctrl.rssi,
                            local_ht40,
                            now_us,
                        );
                        self.peering
                            .seed_peer_metric_from_rssi(&hdr.addr2, rx_ctrl.rssi);
                    }
                }
            }
        }

        self.process_peering_events(now_us, io);
        self.drain_hwmp_pending(now_us, io);
    }

    pub fn on_tx_ethernet(
        &mut self,
        eth_frame: &[u8],
        now_us: i64,
        io: &mut IO,
    ) -> bool {
        if eth_frame.len() < 14 {
            return false;
        }
        if self.peering.is_data_tx_muted() {
            self.tx_csa_muted = self.tx_csa_muted.saturating_add(1);
            return false;
        }
        let mut dst_mac = ZERO_MAC;
        let mut src_mac = ZERO_MAC;
        dst_mac.copy_from_slice(&eth_frame[0..6]);
        src_mac.copy_from_slice(&eth_frame[6..12]);
        let ethertype = u16::from_be_bytes([eth_frame[12], eth_frame[13]]);
        let payload = &eth_frame[14..];

        if (dst_mac[0] & 0x01) == 0 && self.cfg.ampdu_enabled && self.cfg.ht_enabled {
            let mesh_dst = self.fwd.proxy_lookup(&dst_mac, now_us).unwrap_or(dst_mac);
            let nh_opt = self
                .hwmp
                .lookup(&self.peering, &mesh_dst, now_us)
                .map(|p| p.next_hop)
                .or_else(|| {
                    if self.peering.is_estab(&mesh_dst) {
                        Some(mesh_dst)
                    } else {
                        None
                    }
                });
            if let Some(nh) = nh_opt {
                if !self.ba.is_tx_ba_established(&nh, 0) {
                    let _ = self.try_initiate_peer_addba(nh, true, now_us, io);
                }
            }
        }

        self.fwd.tx_eth(
            &mut self.peering,
            &mut self.hwmp,
            &mut self.rates,
            &mut self.ba,
            &mut self.ampdu_tx,
            &dst_mac,
            &src_mac,
            ethertype,
            payload,
            now_us,
            io,
        )
    }

    pub fn on_tx_status(&mut self, status: &TxOutcome, now_us: i64, io: &mut IO) {
        if !status.acked && (status.flags & (ffi::sys::RS_TX_FLAG_AMPDU as u8)) != 0 {
            if let Some(p_idx) = self.find_peer_slot_idx(&status.peer_mac) {
                self.pending_ampdu_bar[p_idx] = true;
            }
        }
        let fb = self.rates.record_tx_outcome(status, now_us);
        if fb.peer_found {
            let err_permille = if status.acked {
                0
            } else {
                (fb.consec_failures as u32 * 150).min(950)
            };
            let rate_01 = phy_rate_to_01mbps(fb.current_rate.phy_rate, fb.current_rate.ht40);
            self.peering
                .update_peer_metric(&status.peer_mac, rate_01, err_permille);
        }
        if status.acked {
            self.hwmp
                .on_tx_acked(&self.peering, &status.peer_mac, now_us);
        }
        if fb.newly_failed {
            self.hwmp
                .on_tx_link_failure(&mut self.peering, &status.peer_mac, now_us, io);
        }
        // Snapshot `hw_frontier_ssn` BEFORE refilling the freed hardware slot with
        // newer staged batches; emit the BAR on `tick` so Slot-0 BAR never overtakes
        // concurrent sibling A-MPDUs still in flight in HW slots 1..=3.
        self.on_shared_tx_slot_freed(now_us, io);
    }

    pub fn tick<B: MacBackendIo>(&mut self, now_us: i64, io: &mut B) {
        if !self.peering.is_data_tx_muted() {
            let _ = self.fwd.drain_tx_backlog(
                &mut self.peering,
                &mut self.rates,
                &mut self.ba,
                &mut self.ampdu_tx,
                now_us,
                io,
            );
            let _ = self
                .ampdu_tx
                .flush_expired(now_us, DEFAULT_AMPDU_FLUSH_AGE_US, io);
            self.stage_pending_ampdu_bars();
            self.drain_ready_pending_bars(io);

            if self.cfg.ht_enabled && self.cfg.ampdu_enabled {
                for idx in 0..MESH_MAX_PEERS {
                    if self.peering.peers[idx].in_use
                        && self.peering.peers[idx].mpm_state == MpmState::Estab
                        && self.peering.peers[idx].rate_caps.ht_capable
                    {
                        let pmac = self.peering.peers[idx].mac;
                        if !self.ba.is_tx_ba_established(&pmac, 0) {
                            let _ = self.try_initiate_peer_addba(pmac, true, now_us, io);
                        }
                    }
                }
            }
        }

        let mut expired_rx = [(ZERO_MAC, 0u8); 16];
        let mut expired_rx_cnt = 0usize;
        let mut out_cnt = 0usize;
        {
            let scratch = &mut self.ba_scratch;
            self.ba.ampdu_tick(
                now_us,
                |_peer, _tid, _seq, mpdu| {
                    if out_cnt < scratch.mpdus.len() && mpdu.len() <= MAX_AMPDU_FRAME_LEN {
                        scratch.mpdus[out_cnt].0[..mpdu.len()].copy_from_slice(mpdu);
                        scratch.mpdus[out_cnt].1 = mpdu.len() as u16;
                        out_cnt += 1;
                    }
                },
                |ev| {
                    if let AmpduTickEvent::RxSessionExpired { peer_mac, tid } = ev {
                        if expired_rx_cnt < expired_rx.len() {
                            expired_rx[expired_rx_cnt] = (peer_mac, tid);
                            expired_rx_cnt += 1;
                        }
                    }
                },
            );
        }
        for idx in 0..out_cnt {
            let mlen = self.ba_scratch.mpdus[idx].1 as usize;
            if mlen > 1 {
                let st = match self.ba_scratch.mpdus[idx].0[0] {
                    1 => RxCryptoStatus::HwOk,
                    2 => RxCryptoStatus::HwKeyMiss,
                    _ => RxCryptoStatus::None,
                };
                self.fwd.rx_data_frame(
                    &mut self.peering,
                    &mut self.hwmp,
                    &mut self.rates,
                    Some(&mut self.ba),
                    &mut self.ampdu_tx,
                    &self.ba_scratch.mpdus[idx].0[1..mlen],
                    st,
                    now_us,
                    io,
                );
                self.ba_rx_reordered = self.ba_rx_reordered.saturating_add(1);
            }
        }
        for &(peer_mac, tid) in expired_rx.iter().take(expired_rx_cnt) {
            io.hw_ba_rx_teardown(&peer_mac, tid);
        }
        if self.cfg.ampdu_enabled {
            self.ba.drain_all_rx_hw_resync(|peer_mac, tid, new_ssn| {
                let _ = io.hw_ba_rx_setup_vif(
                    0,
                    &peer_mac,
                    tid,
                    new_ssn,
                    HW_BA_RX_SCOREBOARD_WIN_SIZE,
                );
            });
        }

        if now_us >= self.next_beacon_us {
            io.notify_coex_tbtt();
            let _ = self.peering.send_beacon(now_us, io);
            let interval_us = (self.peering.cfg.beacon_interval_tu as i64).max(20) * 1024;
            self.next_beacon_us = now_us.saturating_add(interval_us);
        }

        self.peering.tick(now_us, io);
        self.process_peering_events(now_us, io);

        self.hwmp.tick(&mut self.peering, now_us, io);
        self.drain_hwmp_pending(now_us, io);
        self.fwd.tick(now_us);
    }

    pub fn request_channel_switch(
        &mut self,
        ch: u8,
        bw: ChannelBandwidth,
        count: u8,
        now_us: i64,
        io: &mut IO,
    ) -> bool {
        let ok = self
            .peering
            .request_channel_switch(ch, bw, count, now_us, io);
        if ok && count == 0 {
            self.process_peering_events(now_us, io);
        }
        ok
    }

    pub fn stats(&self) -> MeshNodeStats {
        MeshNodeStats {
            estab_peers: self.peering.estab_count(),
            channel: self.peering.cfg.channel,
            bandwidth: match self.peering.cfg.bandwidth {
                ChannelBandwidth::Bw20 => 0,
                ChannelBandwidth::Bw40Above => 1,
                ChannelBandwidth::Bw40Below => 2,
            },
            peering: self.peering.stats,
            hwmp: self.hwmp.stats,
            fwd: self.fwd.stats,
            tx_csa_muted: self.tx_csa_muted,
            addba_tx: self.addba_tx,
            addba_rx: self.addba_rx,
            ba_rx_reordered: self.ba_rx_reordered,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ampdu::TxBaState;
    use crate::crypto::ccmp_encrypt_frame;
    use crate::frame::{
        BufWriter, LlcSnap, MacHeader, MeshControl, MESH_CTRL_AE_NONE,
        QOS_MESH_CTRL_PRESENT,
    };
    use crate::rate::{PHY_RATE_MCS0_LGI, PHY_RATE_MCS7_SGI};
    use crate::types::{KeyCipher, OperatingMode};

    #[derive(Clone)]
    struct SimTxItem {
        payload: std::vec::Vec<u8>,
        rate: u32,
        flags: u8,
        crypto_key_slot: u8,
        tx_retries_limit: u8,
    }

    struct SimIo {
        own_mac: MacAddr,
        tx_queue: std::vec::Vec<SimTxItem>,
        rx_eth: std::vec::Vec<std::vec::Vec<u8>>,
        hw_keys: [Option<(MacAddr, [u8; 16])>; 16],
        ba_rx_active: std::vec::Vec<(MacAddr, u8)>,
        ba_rx_setups: std::vec::Vec<(u8, MacAddr, u8, u16, u8)>,
        channel: u8,
        bw: ChannelBandwidth,
        iface_up: bool,
        seed: u64,
        allow_hw_crypto: bool,
        ampdu_batch_count: u32,
        mesh_filter_mac: Option<MacAddr>,
        mesh_filter_slot: Option<u8>,
    }

    impl SimIo {
        fn new(own_mac: MacAddr, seed: u64) -> Self {
            Self {
                own_mac,
                tx_queue: std::vec::Vec::new(),
                rx_eth: std::vec::Vec::new(),
                hw_keys: [None; 16],
                ba_rx_active: std::vec::Vec::new(),
                ba_rx_setups: std::vec::Vec::new(),
                channel: 1,
                bw: ChannelBandwidth::Bw20,
                iface_up: false,
                seed,
                allow_hw_crypto: true,
                ampdu_batch_count: 0,
                mesh_filter_mac: None,
                mesh_filter_slot: None,
            }
        }
    }

    impl MacBackendIo for SimIo {
        fn now_us(&self) -> i64 { 0 }
        fn fill_random(&mut self, out: &mut [u8]) -> Result<(), ()> {
            for b in out.iter_mut() {
                self.seed = self.seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                *b = (self.seed >> 33) as u8;
            }
            Ok(())
        }
        fn tx_80211(&mut self, req: TxFrameRequest<'_>) -> Result<(), ()> {
            self.tx_queue.push(SimTxItem {
                payload: req.payload.to_vec(),
                rate: req.rate,
                flags: req.flags,
                crypto_key_slot: req.crypto_key_slot,
                tx_retries_limit: req.tx_retries_limit,
            });
            Ok(())
        }
        fn tx_ampdu_batch(
            &mut self,
            requests: &[TxFrameRequest<'_>],
            _tid: u8,
            flags: u8,
            crypto_key_slot: u8,
            rate: u32,
            _tx_ctx: usize,
        ) -> Result<(), ()> {
            self.ampdu_batch_count += 1;
            for req in requests {
                self.tx_queue.push(SimTxItem {
                    payload: req.payload.to_vec(),
                    rate,
                    flags,
                    crypto_key_slot,
                    tx_retries_limit: req.tx_retries_limit,
                });
            }
            Ok(())
        }
        fn rx_to_netif(&mut self, _: ffi::sys::rs_mac_interface_type_t, eth: &[u8]) -> Result<(), ()> {
            self.rx_eth.push(eth.to_vec());
            Ok(())
        }
        fn mark_iface_up(&mut self, _: ffi::sys::rs_mac_interface_type_t) { self.iface_up = true; }
        fn mark_iface_down(&mut self, _: ffi::sys::rs_mac_interface_type_t) { self.iface_up = false; }
        fn change_channel_ex(&mut self, ch: u8, bw: ChannelBandwidth) {
            self.channel = ch;
            self.bw = bw;
        }
        fn set_operating_mode(&mut self, _: OperatingMode) {}
        fn filters_set_scanning(&mut self, _: u8, _: &MacAddr) {}
        fn filters_set_client(&mut self, _: u8, _: &MacAddr, _: &MacAddr) {}
        fn filters_set_ap(&mut self, _: u8, _: &MacAddr) {}
        fn filters_set_mesh(&mut self, slot: u8, own_addr: &MacAddr) {
            self.mesh_filter_slot = Some(slot);
            self.mesh_filter_mac = Some(*own_addr);
        }
        fn hw_crypto_set_key(&mut self, slot: u8, mac: &MacAddr, _: KeyCipher, key: &[u8; 16], _: bool) -> bool {
            if !self.allow_hw_crypto {
                return false;
            }
            self.hw_keys[slot as usize] = Some((*mac, *key));
            true
        }
        fn hw_crypto_clear_key(&mut self, slot: u8) {
            self.hw_keys[slot as usize] = None;
        }
        fn hw_ba_rx_setup(&mut self, peer_mac: &MacAddr, tid: u8, _ssn: u16, _win_size: u8) -> bool {
            if !self.ba_rx_active.contains(&(*peer_mac, tid)) {
                self.ba_rx_active.push((*peer_mac, tid));
            }
            true
        }
        fn hw_ba_rx_setup_vif(
            &mut self,
            if_idx: u8,
            peer_mac: &MacAddr,
            tid: u8,
            ssn: u16,
            win_size: u8,
        ) -> bool {
            self.ba_rx_setups
                .push((if_idx, *peer_mac, tid, ssn, win_size));
            self.hw_ba_rx_setup(peer_mac, tid, ssn, win_size)
        }
        fn hw_ba_rx_teardown(&mut self, peer_mac: &MacAddr, tid: u8) {
            self.ba_rx_active.retain(|&(m, t)| m != *peer_mac || t != tid);
        }
        fn get_iface_mac(&self, _: ffi::sys::rs_mac_interface_type_t) -> MacAddr { self.own_mac }
        fn post_wifi_event(&mut self, _: i32, _: &[u8]) {}
        fn notify_coex_tbtt(&mut self) {}
        fn log(&self, _: u8, _: &str, _: &str) {}
    }

    fn make_mesh_cfg(sae: bool, root_mode: MeshRootMode) -> MeshConfig {
        let mut cfg = MeshConfig::default();
        cfg.mesh_id[..12].copy_from_slice(b"openmac-mesh");
        cfg.mesh_id_len = 12;
        cfg.passphrase[..17].copy_from_slice(b"openmac-test-mesh");
        cfg.passphrase_len = 17;
        cfg.sae_enabled = sae;
        cfg.h2e_enabled = true;
        cfg.pmf_enabled = true;
        cfg.ht_enabled = true;
        cfg.ampdu_enabled = true;
        cfg.bandwidth = ChannelBandwidth::Bw40Above;
        cfg.root_mode = root_mode;
        cfg
    }

    fn default_rx_meta(ch: u8) -> RxFrameMeta {
        RxFrameMeta {
            rssi: -46,
            rate: PHY_RATE_MCS0_LGI as u8,
            mcs: 4,
            sig_mode: 1,
            cwb: true,
            sgi: true,
            channel: ch,
            secondary_channel: 1,
            filter_match: 0,
            timestamp_us: 0,
            hw_crypto: RxCryptoStatus::None,
        }
    }

    fn make_eth(dst: MacAddr, src: MacAddr, ethertype: u16, payload: &[u8]) -> std::vec::Vec<u8> {
        let mut v = std::vec::Vec::with_capacity(14 + payload.len());
        v.extend_from_slice(&dst);
        v.extend_from_slice(&src);
        v.extend_from_slice(&ethertype.to_be_bytes());
        v.extend_from_slice(payload);
        v
    }

    /// Delivers queued frames across an arbitrary topology adjacency matrix.
    fn step_sim(
        nodes: &mut [MeshNode<SimIo>],
        ios: &mut [SimIo],
        links: &[(usize, usize)],
        now_us: i64,
    ) {
        let mut outboxes: std::vec::Vec<std::vec::Vec<SimTxItem>> =
            ios.iter_mut().map(|io| io.tx_queue.drain(..).collect()).collect();

        for (src_idx, frames) in outboxes.iter_mut().enumerate() {
            let meta = default_rx_meta(nodes[src_idx].peering.cfg.channel);
            for item in frames.drain(..) {
                for &(a, b) in links {
                    let dst_idx = if a == src_idx {
                        b
                    } else if b == src_idx {
                        a
                    } else {
                        continue;
                    };
                    let mut dst_io = core::mem::replace(&mut ios[dst_idx], SimIo::new(ZERO_MAC, 1));
                    nodes[dst_idx].on_rx_frame(
                        &item.payload,
                        &meta,
                        RxCryptoStatus::None,
                        now_us,
                        &mut dst_io,
                    );
                    ios[dst_idx] = dst_io;
                }
            }
        }
    }

    fn alloc_empty_mesh_nodes<const N: usize>() -> std::vec::Vec<MeshNode<SimIo>> {
        let boxed: std::boxed::Box<[MeshNode<SimIo>; N]> = unsafe {
            let layout = std::alloc::Layout::new::<[MeshNode<SimIo>; N]>();
            let ptr = std::alloc::alloc_zeroed(layout) as *mut [MeshNode<SimIo>; N];
            assert!(!ptr.is_null());
            std::boxed::Box::from_raw(ptr)
        };
        (boxed as std::boxed::Box<[MeshNode<SimIo>]>).into_vec()
    }

    fn alloc_mesh_nodes<const N: usize>(
        specs: [(MeshConfig, MacAddr); N],
    ) -> std::vec::Vec<MeshNode<SimIo>> {
        let mut nodes = alloc_empty_mesh_nodes::<N>();
        for (i, (cfg, mac)) in specs.into_iter().enumerate() {
            let mut io = SimIo::new(mac, 0);
            nodes[i].init(cfg, mac, 0, &mut io);
        }
        nodes
    }

    #[test]
    fn two_node_sae_h2e_peering_addba_and_encrypted_data() {
        let mac1 = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
        let mac2 = [0x02, 0x00, 0x00, 0x00, 0x00, 0x02];

        let mut nodes = alloc_mesh_nodes([
            (make_mesh_cfg(true, MeshRootMode::NonRoot), mac1),
            (make_mesh_cfg(true, MeshRootMode::NonRoot), mac2),
        ]);
        let mut ios = [SimIo::new(mac1, 101), SimIo::new(mac2, 202)];

        // Trigger initial beacons & peering
        let mut t = 100_000i64;
        for _ in 0..12 {
            for i in 0..2 {
                nodes[i].tick(t, &mut ios[i]);
            }
            step_sim(&mut nodes, &mut ios, &[(0, 1)], t + 1_000);
            t += 120_000;
        }

        assert_eq!(nodes[0].stats().estab_peers, 1);
        assert_eq!(nodes[1].stats().estab_peers, 1);
        assert!(ios[0].iface_up && ios[1].iface_up);
        assert!(nodes[0].peering.find_peer(&mac2).unwrap().pmf_active);
        assert!(nodes[0].peering.find_peer(&mac2).unwrap().has_peer_mgtk);
        assert!(nodes[0].peering.find_peer(&mac2).unwrap().has_peer_igtk);
        assert_eq!(nodes[0].ba.tx_state(&mac2, 0), TxBaState::Established);
        assert_eq!(nodes[1].ba.tx_state(&mac1, 0), TxBaState::Established);

        // Send Ethernet unicast frame from node 0 -> node 1
        let eth = make_eth(mac2, mac1, 0x0800, b"hello-2node-mesh");
        assert!(nodes[0].on_tx_ethernet(&eth, t, &mut ios[0]));
        for _ in 0..6 {
            t += 5_000;
            nodes[0].tick(t, &mut ios[0]);
            nodes[1].tick(t, &mut ios[1]);
            step_sim(&mut nodes, &mut ios, &[(0, 1)], t + 1_000);
        }

        assert_eq!(ios[1].rx_eth.len(), 1);
        assert_eq!(ios[1].rx_eth[0], eth);
    }

    #[test]
    fn three_node_multihop_sae_h2e_forwarding_and_perr_recovery() {
        // Linear 3-hop topology: Node0 <-> Node1 <-> Node2 (Node0 cannot hear Node2 directly!)
        let mac0 = [0x02, 0x00, 0x00, 0x00, 0x00, 0x10];
        let mac1 = [0x02, 0x00, 0x00, 0x00, 0x00, 0x20];
        let mac2 = [0x02, 0x00, 0x00, 0x00, 0x00, 0x30];

        let mut nodes = alloc_mesh_nodes([
            (make_mesh_cfg(true, MeshRootMode::NonRoot), mac0),
            (make_mesh_cfg(true, MeshRootMode::NonRoot), mac1),
            (make_mesh_cfg(true, MeshRootMode::NonRoot), mac2),
        ]);
        let mut ios = [
            SimIo::new(mac0, 11),
            SimIo::new(mac1, 22),
            SimIo::new(mac2, 33),
        ];
        let links = [(0, 1), (1, 2)];

        let mut t = 100_000i64;
        for _ in 0..14 {
            for i in 0..3 {
                nodes[i].tick(t, &mut ios[i]);
            }
            step_sim(&mut nodes, &mut ios, &links, t + 1_000);
            t += 120_000;
        }

        assert_eq!(nodes[0].stats().estab_peers, 1);
        assert_eq!(nodes[1].stats().estab_peers, 2);
        assert_eq!(nodes[2].stats().estab_peers, 1);

        // Node0 sends unicast IPv4 frame to Node2 -> triggers multi-hop PREQ/PREP + 4-addr forward via Node1
        let eth = make_eth(mac2, mac0, 0x0800, b"hop1-to-hop2-to-hop3");
        assert!(nodes[0].on_tx_ethernet(&eth, t, &mut ios[0]));

        for _ in 0..8 {
            t += 5_000;
            for i in 0..3 {
                nodes[i].tick(t, &mut ios[i]);
            }
            step_sim(&mut nodes, &mut ios, &links, t + 1_000);
        }

        assert_eq!(ios[2].rx_eth.len(), 1);
        assert_eq!(ios[2].rx_eth[0], eth);
        assert_eq!(nodes[1].stats().fwd.fwd_tx, 1);

        // Test fwd_no_path PERR emission: Node1 receives a 4-addr frame for unknown destination mac_unknown
        let mac_unknown = [0x02, 0x00, 0x00, 0x00, 0x00, 0x99];
        let next_rx_seq = nodes[1].ba.rx_win_start(&mac0, 0).unwrap_or(0);
        let mut hdr = MacHeader::data_4addr(
            Some(QOS_MESH_CTRL_PRESENT),
            mac1,
            mac0,
            mac_unknown,
            mac0,
            next_rx_seq,
        );
        hdr.protected_frame = true;
        let mut hdr_buf = [0u8; 32];
        let hlen = {
            let mut w = BufWriter::new(&mut hdr_buf);
            hdr.write(&mut w).unwrap();
            w.len()
        };
        let mut body_buf = [0u8; 64];
        let blen = {
            let mut w = BufWriter::new(&mut body_buf);
            MeshControl {
                flags: MESH_CTRL_AE_NONE,
                ae_mode: MESH_CTRL_AE_NONE,
                ttl: 10,
                seqno: 9999,
                addr5: ZERO_MAC,
                addr6: ZERO_MAC,
            }
            .write(&mut w)
            .unwrap();
            LlcSnap { ethertype: 0x0800 }.write(&mut w).unwrap();
            w.write_bytes(b"lost").unwrap();
            w.len()
        };
        let mut enc_frame = [0u8; 160];
        let mtk01 = nodes[0].peering.find_peer(&mac1).unwrap().mtk.clone();
        nodes[0].peering.find_peer_mut(&mac1).unwrap().tx_pn += 1;
        let pn = nodes[0].peering.find_peer(&mac1).unwrap().tx_pn;
        let elen = ccmp_encrypt_frame(&mtk01, pn, 0, &hdr_buf[..hlen], &body_buf[..blen], &mut enc_frame).unwrap();

        let prev_perr = nodes[1].stats().hwmp.perr_tx;
        nodes[1].on_rx_frame(&enc_frame[..elen], &default_rx_meta(1), RxCryptoStatus::None, t, &mut ios[1]);
        assert_eq!(nodes[1].stats().fwd.fwd_no_path, 1);
        assert_eq!(nodes[1].stats().hwmp.perr_tx, prev_perr + 1);

        // Test TX-failure link break PERR + recovery PREQ on Node0
        let prev_preq0 = nodes[0].stats().hwmp.preq_tx;
        let prev_perr0 = nodes[0].stats().hwmp.perr_tx;
        for f in 0..DEFAULT_LINK_FAIL_THRESHOLD {
            nodes[0].on_tx_status(
                &TxOutcome {
                    peer_mac: mac1,
                    rate: PHY_RATE_MCS0_LGI,
                    flags: 0,
                    retry_count: 3,
                    acked: false,
                    tx_ctx: 0,
                },
                t + 100 * (f as i64 + 1),
                &mut ios[0],
            );
        }
        assert!(nodes[0].rates.is_link_failed(&mac1));
        assert_eq!(nodes[0].stats().hwmp.perr_tx, prev_perr0 + 1);
        assert_eq!(nodes[0].stats().hwmp.preq_tx, prev_preq0 + 1);
    }

    #[test]
    fn proactive_rann_and_proactive_preq_build_mesh_trees() {
        let mac0 = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
        let mac1 = [0x02, 0x00, 0x00, 0x00, 0x00, 0x02];
        let mac2 = [0x02, 0x00, 0x00, 0x00, 0x00, 0x03];

        // 1. RANN Root mode (Node0 is root) in 3-node line
        let mut nodes = alloc_mesh_nodes([
            (make_mesh_cfg(false, MeshRootMode::RannRoot), mac0),
            (make_mesh_cfg(false, MeshRootMode::NonRoot), mac1),
            (make_mesh_cfg(false, MeshRootMode::NonRoot), mac2),
        ]);
        let mut ios = [SimIo::new(mac0, 1), SimIo::new(mac1, 2), SimIo::new(mac2, 3)];
        let links = [(0, 1), (1, 2)];

        let mut t = 100_000i64;
        for _ in 0..8 {
            for i in 0..3 {
                nodes[i].tick(t, &mut ios[i]);
            }
            step_sim(&mut nodes, &mut ios, &links, t + 500);
            t += 100_000;
        }
        // Advance to 5000 ms to fire RANN
        t = 5_200_000;
        for _ in 0..6 {
            for i in 0..3 {
                nodes[i].tick(t, &mut ios[i]);
            }
            step_sim(&mut nodes, &mut ios, &links, t + 500);
            t += 10_000;
        }
        assert!(nodes[0].stats().hwmp.rann_tx >= 1);
        assert!(nodes[1].stats().hwmp.rann_rx >= 1);
        assert!(nodes[2].stats().hwmp.rann_rx >= 1);
        assert!(nodes[2].hwmp.lookup(&nodes[2].peering, &mac0, t).is_some());
        assert!(nodes[0].hwmp.lookup(&nodes[0].peering, &mac2, t).is_some());

        // 2. Proactive PREQ Root mode (Node0 sends proactive PREQ with PROACTIVE_PREP)
        let mut pnodes = alloc_mesh_nodes([
            (make_mesh_cfg(false, MeshRootMode::ProactivePreqRoot), mac0),
            (make_mesh_cfg(false, MeshRootMode::NonRoot), mac1),
        ]);
        let mut pios = [SimIo::new(mac0, 4), SimIo::new(mac1, 5)];
        let mut pt = 100_000i64;
        for _ in 0..6 {
            pnodes[0].tick(pt, &mut pios[0]);
            pnodes[1].tick(pt, &mut pios[1]);
            step_sim(&mut pnodes, &mut pios, &[(0, 1)], pt + 500);
            pt += 100_000;
        }
        pt = 5_200_000;
        for _ in 0..4 {
            pnodes[0].tick(pt, &mut pios[0]);
            pnodes[1].tick(pt, &mut pios[1]);
            step_sim(&mut pnodes, &mut pios, &[(0, 1)], pt + 500);
            pt += 10_000;
        }
        assert!(pnodes[0].hwmp.lookup(&pnodes[0].peering, &mac1, pt).is_some());
        assert!(pnodes[1].hwmp.lookup(&pnodes[1].peering, &mac0, pt).is_some());
        assert!(pnodes[1].stats().hwmp.prep_tx >= 1);
    }

    #[test]
    fn proxy_pxu_pxuc_csa_mcs_ramp_ampdu_ba_and_hw_crypto_paths() {
        let mac0 = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
        let mac1 = [0x02, 0x00, 0x00, 0x00, 0x00, 0x02];
        let ext0 = [0x02, 0xAA, 0x00, 0x00, 0x00, 0x10];

        let mut nodes = alloc_mesh_nodes([
            (make_mesh_cfg(true, MeshRootMode::NonRoot), mac0),
            (make_mesh_cfg(true, MeshRootMode::NonRoot), mac1),
        ]);
        let mut ios = [SimIo::new(mac0, 71), SimIo::new(mac1, 82)];

        let mut t = 100_000i64;
        for _ in 0..12 {
            nodes[0].tick(t, &mut ios[0]);
            nodes[1].tick(t, &mut ios[1]);
            step_sim(&mut nodes, &mut ios, &[(0, 1)], t + 500);
            t += 120_000;
        }
        assert_eq!(nodes[0].stats().estab_peers, 1);
        assert!(ios[0].hw_keys.iter().any(|k| k.is_some()));

        // Dynamic MCS rate ramp-up from seeded rate to MCS7 SGI via TX status ACKs
        for _ in 0..120 {
            let dec = nodes[0].rates.select_rate(&mac1, t);
            nodes[0].on_tx_status(
                &TxOutcome {
                    peer_mac: mac1,
                    rate: dec.phy_rate,
                    flags: 0,
                    retry_count: 0,
                    acked: true,
                    tx_ctx: 0,
                },
                t + 200,
                &mut ios[0],
            );
            t += 1_000;
        }
        let ramped = nodes[0].rates.get_peer(&mac1).unwrap().current_rate();
        assert_eq!(ramped.phy_rate, PHY_RATE_MCS7_SGI);
        assert!(ramped.ht40);

        // Resolve HWMP path mac0 <-> mac1 before A-MPDU burst
        {
            let n0 = &mut nodes[0];
            assert!(n0.hwmp.trigger_preq(&mut n0.peering, &mac1, t, &mut ios[0]));
        }
        for _ in 0..4 {
            t += 1_000;
            step_sim(&mut nodes, &mut ios, &[(0, 1)], t);
        }
        assert!(nodes[0].hwmp.lookup(&nodes[0].peering, &mac1, t).is_some());

        // Proxy learning & PXU/PXUC + 8-subframe A-MPDU batch TX + out-of-order RX BA reordering!
        for seq_i in 0..8u8 {
            let eth = make_eth(mac1, ext0, 0x0800, &[seq_i; 32]);
            assert!(nodes[0].on_tx_ethernet(&eth, t + seq_i as i64 * 10, &mut ios[0]));
        }
        assert_eq!(ios[0].ampdu_batch_count, 1);
        assert_eq!(nodes[0].stats().fwd.pxu_tx, 1);

        // Deliver in reverse order (data frames) after action frames (PXU) so RX BA reorders them!
        let mut action_frames = std::vec::Vec::new();
        let mut data_frames = std::vec::Vec::new();
        for item in ios[0].tx_queue.drain(..) {
            let fc = u16::from_le_bytes([item.payload[0], item.payload[1]]);
            if ((fc >> 2) & 0x03) == FC_TYPE_MGMT as u16 {
                action_frames.push(item);
            } else {
                assert_ne!(item.flags & (ffi::sys::RS_TX_FLAG_HT40 as u8), 0);
                data_frames.push(item);
            }
        }
        let meta = default_rx_meta(1);
        for item in action_frames {
            nodes[1].on_rx_frame(&item.payload, &meta, RxCryptoStatus::None, t, &mut ios[1]);
        }
        assert_eq!(nodes[1].fwd.proxy_lookup(&ext0, t), Some(mac0));
        assert_eq!(nodes[1].stats().fwd.pxuc_tx, 1);

        // Deliver data frames out-of-order: frames 1..7 first, then frame 0!
        assert_eq!(data_frames.len(), 8);
        for item in data_frames[1..].iter() {
            nodes[1].on_rx_frame(&item.payload, &meta, RxCryptoStatus::HwKeyMiss, t, &mut ios[1]);
        }
        // None delivered yet because frame 0 is still missing!
        assert_eq!(ios[1].rx_eth.len(), 0);
        // Now frame 0 arrives -> all 8 delivered in strict sequence order!
        nodes[1].on_rx_frame(&data_frames[0].payload, &meta, RxCryptoStatus::HwKeyMiss, t, &mut ios[1]);
        assert_eq!(ios[1].rx_eth.len(), 8);
        for (idx, eth) in ios[1].rx_eth.iter().enumerate() {
            assert_eq!(eth[14], idx as u8);
            assert_eq!(&eth[6..12], &ext0);
        }

        // Verify HW_MIC_ERR drops & counts decrypt error, and HW_OK skips SW decrypt!
        let prev_err = nodes[1].stats().fwd.rx_decrypt_errors;
        nodes[1].on_rx_frame(&data_frames[0].payload, &meta, RxCryptoStatus::HwMicErr, t, &mut ios[1]);
        assert_eq!(nodes[1].stats().fwd.rx_decrypt_errors, prev_err + 1);

        // Build a synthetic HW_OK decrypted 4-addr frame (plaintext body after 8-byte CCMP hdr + 8-byte zero MIC)
        let next_rx_seq = nodes[1].ba.rx_win_start(&mac0, 0).unwrap_or(0);
        let mut hdr = MacHeader::data_4addr(Some(QOS_MESH_CTRL_PRESENT), mac1, mac0, mac1, mac0, next_rx_seq);
        hdr.protected_frame = true;
        let mut hw_ok_buf = [0u8; 128];
        let hw_ok_len = {
            let mut w = BufWriter::new(&mut hw_ok_buf);
            hdr.write(&mut w).unwrap();
            let mut chdr = [0u8; 8];
            crate::frame::ccmp_write_hdr(&mut chdr, 900, 0).unwrap();
            w.write_bytes(&chdr).unwrap();
            MeshControl {
                flags: MESH_CTRL_AE_NONE,
                ae_mode: MESH_CTRL_AE_NONE,
                ttl: 10,
                seqno: 7777,
                addr5: ZERO_MAC,
                addr6: ZERO_MAC,
            }
            .write(&mut w)
            .unwrap();
            LlcSnap { ethertype: 0x0800 }.write(&mut w).unwrap();
            w.write_bytes(b"hw-ok-plain").unwrap();
            w.write_zeros(8).unwrap();
            w.len()
        };
        let rx_before = ios[1].rx_eth.len();
        nodes[1].on_rx_frame(&hw_ok_buf[..hw_ok_len], &meta, RxCryptoStatus::HwOk, t, &mut ios[1]);
        assert_eq!(ios[1].rx_eth.len(), rx_before + 1);
        assert_eq!(&ios[1].rx_eth[rx_before][14..], b"hw-ok-plain");

        // CSA MCSA propagation from Node0 -> Node1 and TBTT switch execution!
        assert!(nodes[0].request_channel_switch(6, ChannelBandwidth::Bw40Below, 2, t, &mut ios[0]));
        step_sim(&mut nodes, &mut ios, &[(0, 1)], t + 100);
        assert!(nodes[1].peering.csa.active);

        let tbtt = 100 * 1024;
        nodes[0].tick(t + tbtt, &mut ios[0]);
        nodes[1].tick(t + tbtt, &mut ios[1]);
        assert!(nodes[0].peering.is_data_tx_muted());
        assert!(!nodes[0].on_tx_ethernet(&make_eth(mac1, mac0, 0x0800, b"muted"), t + tbtt, &mut ios[0]));
        assert_eq!(nodes[0].stats().tx_csa_muted, 1);

        nodes[0].tick(t + tbtt * 2 + 200, &mut ios[0]);
        nodes[1].tick(t + tbtt * 2 + 200, &mut ios[1]);
        assert_eq!(ios[0].channel, 6);
        assert_eq!(ios[1].channel, 6);
        assert_eq!(ios[0].bw, ChannelBandwidth::Bw40Below);
        assert_eq!(ios[1].bw, ChannelBandwidth::Bw40Below);
    }

    #[test]
    fn mesh_init_configures_channel_and_mesh_rx_filter() {
        let mac = [0x02, 0x00, 0x00, 0x00, 0x00, 0x42];
        let mut cfg = make_mesh_cfg(true, MeshRootMode::NonRoot);
        cfg.channel = 6;
        cfg.bandwidth = ChannelBandwidth::Bw40Below;

        let mut node = MeshNode::empty();
        let mut io = SimIo::new(mac, 99);
        assert!(node.init(cfg, mac, 1_000, &mut io));
        assert_eq!(io.channel, 6);
        assert_eq!(io.bw, ChannelBandwidth::Bw40Below);
        assert_eq!(io.mesh_filter_slot, Some(0));
        assert_eq!(io.mesh_filter_mac, Some(mac));
    }

    #[test]
    fn unprotected_spectrum_mgmt_csa_rejected_when_sae_enabled() {
        let mac_local = [0x02, 0x00, 0x00, 0x00, 0x00, 0x10];
        let mac_peer = [0x02, 0x00, 0x00, 0x00, 0x00, 0x20];
        let mut node = MeshNode::empty();
        let mut io = SimIo::new(mac_local, 77);
        assert!(node.init(
            make_mesh_cfg(true, MeshRootMode::NonRoot),
            mac_local,
            1_000,
            &mut io
        ));

        let mut buf = [0u8; 128];
        let mut w = BufWriter::new(&mut buf);
        crate::frame::SpectrumCsaAction {
            csa: crate::frame::CsaIe {
                channel_switch_mode: 1,
                new_channel: 11,
                channel_switch_count: 2,
            },
            ext_csa: None,
            mesh_csa_params: None,
            mmie: None,
        }
        .build(&mut w, mac_local, mac_peer, mac_peer, 1)
        .unwrap();

        let meta = RxFrameMeta {
            rssi: -50,
            rate: 0x0B,
            mcs: 0,
            sig_mode: 0,
            cwb: false,
            sgi: false,
            channel: 1,
            secondary_channel: 0,
            filter_match: 0,
            timestamp_us: 2_000,
            hw_crypto: RxCryptoStatus::None,
        };
        let pmf_before = node.hwmp.stats.pmf_errors;
        node.on_rx_frame(w.written(), &meta, RxCryptoStatus::None, 2_000, &mut io);
        assert_eq!(node.hwmp.stats.pmf_errors, pmf_before + 1);
        assert!(!node.peering.csa.active);
    }

    #[test]
    fn mesh_ampdu_disabled_declines_addba_without_installing_ba_or_hw_rx_ba() {
        let mac0 = [0x02, 0x00, 0x00, 0x00, 0x00, 0x31];
        let mac1 = [0x02, 0x00, 0x00, 0x00, 0x00, 0x32];
        let mut cfg0 = make_mesh_cfg(false, MeshRootMode::NonRoot);
        cfg0.ht_enabled = true;
        cfg0.ampdu_enabled = false;
        let mut cfg1 = make_mesh_cfg(false, MeshRootMode::NonRoot);
        cfg1.ht_enabled = true;
        cfg1.ampdu_enabled = false;

        let mut nodes = alloc_empty_mesh_nodes::<2>();
        let mut ios = [SimIo::new(mac0, 101), SimIo::new(mac1, 102)];
        assert!(nodes[0].init(cfg0, mac0, 1_000, &mut ios[0]));
        assert!(nodes[1].init(cfg1, mac1, 1_000, &mut ios[1]));

        let mut t = 2_000i64;
        for _ in 0..8 {
            nodes[0].tick(t, &mut ios[0]);
            nodes[1].tick(t, &mut ios[1]);
            step_sim(&mut nodes, &mut ios, &[(0, 1)], t + 500);
            t += 120_000;
        }
        assert!(nodes[0].peering.is_estab(&mac1));
        assert_eq!(nodes[0].stats().addba_tx, 0);
        assert!(ios[0].ba_rx_active.is_empty());
        ios[0].tx_queue.clear();

        // Peer sends an incoming AddbaReq to node 0 -> must decline (status 37) and leave ba_rx_active empty.
        let mut addba_buf = [0u8; 64];
        let addba_len = {
            let mut w = BufWriter::new(&mut addba_buf);
            BlockAckAction::AddbaReq {
                dialog_token: 5,
                ba_param_set: encode_ba_param_set(false, true, 0, 8),
                timeout: 0,
                starting_seq_ctrl: encode_ssc(0),
            }
            .build(&mut w, mac0, mac1, mac1, 1)
            .unwrap();
            w.len()
        };
        nodes[0].on_rx_frame(
            &addba_buf[..addba_len],
            &default_rx_meta(1),
            RxCryptoStatus::None,
            t + 1_000,
            &mut ios[0],
        );
        assert!(ios[0].ba_rx_active.is_empty());
        assert_eq!(nodes[0].ba.rx_state(&mac1, 0), RxBaState::Idle);
        assert_eq!(ios[0].tx_queue.len(), 1);
        let (_, hlen) = MacHeader::parse(&ios[0].tx_queue[0].payload).unwrap();
        match BlockAckAction::parse_body(&ios[0].tx_queue[0].payload[hlen..]).unwrap() {
            BlockAckAction::AddbaResp {
                dialog_token,
                status_code,
                ..
            } => {
                assert_eq!(dialog_token, 5);
                assert_eq!(status_code, crate::ampdu::BA_STATUS_DECLINED);
            }
            other => panic!("expected AddbaResp, got {:?}", other),
        }
    }

    #[test]
    fn peer_metric_seeds_from_rssi_and_ignores_1mbps_multicast_or_beacons() {
        let mac0 = [0x02, 0x00, 0x00, 0x00, 0x00, 0x41];
        let mac1 = [0x02, 0x00, 0x00, 0x00, 0x00, 0x42];

        let mut cfg0 = make_mesh_cfg(false, MeshRootMode::NonRoot);
        cfg0.ampdu_enabled = false;
        let mut cfg1 = make_mesh_cfg(false, MeshRootMode::NonRoot);
        cfg1.ampdu_enabled = false;

        let mut nodes = alloc_empty_mesh_nodes::<2>();
        let mut ios = [SimIo::new(mac0, 201), SimIo::new(mac1, 202)];
        assert!(nodes[0].init(cfg0, mac0, 1_000, &mut ios[0]));
        assert!(nodes[1].init(cfg1, mac1, 1_000, &mut ios[1]));

        assert_eq!(crate::mesh_peering::rssi_seed_rate_01mbps(-38), 260);
        assert_eq!(crate::mesh_peering::rssi_seed_rate_01mbps(-70), 130);
        assert_eq!(crate::mesh_peering::rssi_seed_rate_01mbps(-80), 60);

        let mut t = 2_000i64;
        for _ in 0..8 {
            nodes[0].tick(t, &mut ios[0]);
            nodes[1].tick(t, &mut ios[1]);
            step_sim(&mut nodes, &mut ios, &[(0, 1)], t + 500);
            t += 120_000;
        }
        assert!(nodes[0].peering.is_estab(&mac1));
        // default_rx_meta RSSI is >= -65 dBm -> seeded to 260 (26.0 Mbps), NOT 1 Mbps beacon rate (10).
        assert_eq!(nodes[0].peering.find_peer(&mac1).unwrap().last_rate_01mbps, 260);

        // Unicast HT MCS7 RX updates peer metric to 65.0 Mbps (650 in LGI rx_meta_to_01mbps).
        assert!(nodes[1].on_tx_ethernet(&make_eth(mac0, mac1, 0x0800, b"uc-mcs7"), t, &mut ios[1]));
        let uc_frame = ios[1].tx_queue.pop().unwrap().payload;
        let ht_uc_meta = RxFrameMeta {
            rssi: -38,
            rate: 0,
            mcs: 7,
            sig_mode: 1,
            cwb: false,
            sgi: false,
            channel: 1,
            secondary_channel: 0,
            filter_match: 0,
            timestamp_us: 0,
            hw_crypto: RxCryptoStatus::None,
        };
        nodes[0].on_rx_frame(&uc_frame, &ht_uc_meta, RxCryptoStatus::None, t + 1_000, &mut ios[0]);
        let uc_metric = nodes[0].peering.find_peer(&mac1).unwrap().airtime_metric;
        assert_eq!(nodes[0].peering.find_peer(&mac1).unwrap().last_rate_01mbps, 650);

        // Subsequent 1 Mbps multicast data frame and 1 Mbps beacon must NOT overwrite unicast metric!
        ios[1].tx_queue.clear();
        assert!(nodes[1].on_tx_ethernet(&make_eth(crate::BROADCAST_MAC, mac1, 0x0806, b"bcast-1m"), t + 2_000, &mut ios[1]));
        let mc_frame = ios[1].tx_queue.pop().unwrap().payload;
        let bcast_1m_meta = RxFrameMeta {
            rssi: -38,
            rate: 0x00, // PHY_RATE_1M_L -> 10 (1.0 Mbps)
            mcs: 0,
            sig_mode: 0,
            cwb: false,
            sgi: false,
            channel: 1,
            secondary_channel: 0,
            filter_match: 0,
            timestamp_us: 0,
            hw_crypto: RxCryptoStatus::None,
        };
        nodes[0].on_rx_frame(&mc_frame, &bcast_1m_meta, RxCryptoStatus::None, t + 3_000, &mut ios[0]);
        ios[1].tx_queue.clear();
        let _ = nodes[1].peering.send_beacon(t + 4_000, &mut ios[1]);
        let bcn_frame = ios[1].tx_queue.pop().unwrap().payload;
        nodes[0].on_rx_frame(&bcn_frame, &bcast_1m_meta, RxCryptoStatus::None, t + 4_500, &mut ios[0]);

        let p = nodes[0].peering.find_peer(&mac1).unwrap();
        assert_eq!(p.last_rate_01mbps, 650);
        assert_eq!(p.airtime_metric, uc_metric);
    }

    #[test]
    fn mesh_compressed_ba_no_ack_failed_ampdu_bar_and_hw_ba_resync() {
        let mac0 = [0x02, 0x00, 0x00, 0x00, 0x99, 0x01];
        let mac1 = [0x02, 0x00, 0x00, 0x00, 0x99, 0x02];
        let cfg = make_mesh_cfg(false, MeshRootMode::NonRoot);

        let mut node: std::boxed::Box<MeshNode<SimIo>> = unsafe {
            let layout = std::alloc::Layout::new::<MeshNode<SimIo>>();
            let ptr = std::alloc::alloc_zeroed(layout) as *mut MeshNode<SimIo>;
            assert!(!ptr.is_null());
            std::boxed::Box::from_raw(ptr)
        };
        let mut io = SimIo::new(mac0, 321);
        node.init(cfg, mac0, 1_000, &mut io);
        io.tx_queue.clear();

        // Establish RX BA at SSN = 30 and TX BA at SSN = 0 (advanced to next_seq = 12).
        let _ = node.ba.handle_addba_request(mac1, 0, 1, 30, 8, 0, 1_000);
        for _ in 0..12 {
            let _ = node.ba.assign_tx_seq(&mac1, 0);
        }
        let addba = node.ba.initiate_addba(mac1, 0, 8, 0, 1_000).unwrap();
        assert!(node
            .ba
            .handle_addba_response(&mac1, 0, addba.dialog_token, 0, 8, 0, 1_500));
        io.ba_rx_setups.clear();

        // 1) Advancing BAR (SSN = 34) emits Compressed BA (0x94) with NO_ACK + rt=1 and resyncs HW RX BA to 34 / win=64.
        let mut bar_buf = [0u8; 32];
        let bar_len = {
            let mut w = BufWriter::new(&mut bar_buf);
            ControlFrame::compressed_bar(mac0, mac1, 0, 34)
                .write(&mut w)
                .unwrap();
            w.len()
        };
        node.on_rx_frame(
            &bar_buf[..bar_len],
            &default_rx_meta(1),
            RxCryptoStatus::None,
            2_000,
            &mut io,
        );
        assert_eq!(io.ba_rx_setups, vec![(0, mac1, 0, 34, 64)]);
        assert_eq!(io.tx_queue.len(), 1);
        assert_eq!(io.tx_queue[0].payload[0], 0x94);
        assert_eq!(io.tx_queue[0].flags, ffi::sys::RS_TX_FLAG_NO_ACK as u8);
        assert_eq!(io.tx_queue[0].tx_retries_limit, 1);
        io.tx_queue.clear();
        io.ba_rx_setups.clear();

        // 2) Gap ageing after 15 ms triggers hw_ba_rx_setup_vif(0, &mac1, 0, 36, 64).
        let _ = node
            .ba
            .receive_mpdu(&mac1, 0, 35, &[0u8; 36], 3_000, |_, _| {});
        node.tick(18_500, &mut io);
        assert_eq!(io.ba_rx_setups, vec![(0, mac1, 0, 36, 64)]);
        io.tx_queue.clear();

        // 3) Failed A-MPDU TX status snapshots `hw_frontier_ssn = 12` without emitting a
        //    premature Slot-0 BAR inline, and emits Compressed BAR (0x84) at SSN = 12 on `tick`.
        //    First ensure `mac1` is an Estab peer in `node.peering` so BAR staging tracks it.
        let mut peer_node: std::boxed::Box<MeshNode<SimIo>> = unsafe {
            let layout = std::alloc::Layout::new::<MeshNode<SimIo>>();
            let ptr = std::alloc::alloc_zeroed(layout) as *mut MeshNode<SimIo>;
            assert!(!ptr.is_null());
            std::boxed::Box::from_raw(ptr)
        };
        let mut io1 = SimIo::new(mac1, 654);
        peer_node.init(make_mesh_cfg(false, MeshRootMode::NonRoot), mac1, 1_000, &mut io1);
        let mut tp = 2_000i64;
        for _ in 0..6 {
            node.tick(tp, &mut io);
            peer_node.tick(tp, &mut io1);
            for f in io1.tx_queue.drain(..).collect::<std::vec::Vec<_>>() {
                node.on_rx_frame(&f.payload, &default_rx_meta(1), RxCryptoStatus::None, tp + 200, &mut io);
            }
            for f in io.tx_queue.drain(..).collect::<std::vec::Vec<_>>() {
                peer_node.on_rx_frame(&f.payload, &default_rx_meta(1), RxCryptoStatus::None, tp + 400, &mut io1);
            }
            tp += 120_000;
        }
        assert!(node.peering.is_estab(&mac1));
        for _ in 0..12 {
            let _ = node.ba.assign_tx_seq(&mac1, 0);
        }
        let expected_ssn = node.ba.next_tx_seq(&mac1, 0);
        io.tx_queue.clear();

        node.on_tx_status(
            &TxOutcome {
                peer_mac: mac1,
                rate: PHY_RATE_MCS7_SGI,
                flags: ffi::sys::RS_TX_FLAG_AMPDU as u8,
                retry_count: 7,
                acked: false,
                tx_ctx: 0,
            },
            tp + 1_000,
            &mut io,
        );
        assert!(
            io.tx_queue.iter().all(|t| t.payload.first() != Some(&0x84)),
            "Slot-0 BAR must be deferred to tick so it never overtakes sibling HW slots"
        );
        node.tick(tp + 2_000, &mut io);
        let bar_tx = io
            .tx_queue
            .iter()
            .find(|t| !t.payload.is_empty() && t.payload[0] == 0x84)
            .expect("tick after failed mesh A-MPDU TX must emit Compressed BAR (0x84)");
        let parsed_bar = ControlFrame::parse(&bar_tx.payload).unwrap();
        assert_eq!(parsed_bar.starting_seq_num(), expected_ssn);
    }

    #[test]
    fn mesh_addba_slot0_rollback_lazy_retry_and_backlog_spill_without_seq_or_pn_holes() {
        let mac0 = [0x02, 0x00, 0x00, 0x00, 0x00, 0x61];
        let mac1 = [0x02, 0x00, 0x00, 0x00, 0x00, 0x62];

        struct GatedIo {
            inner: SimIo,
            fail_mgmt_tx: bool,
            fail_ampdu_batch: bool,
            batches_sent: usize,
        }
        impl MacBackendIo for GatedIo {
            fn now_us(&self) -> i64 { self.inner.now_us() }
            fn fill_random(&mut self, out: &mut [u8]) -> Result<(), ()> { self.inner.fill_random(out) }
            fn tx_80211(&mut self, req: TxFrameRequest<'_>) -> Result<(), ()> {
                if self.fail_mgmt_tx && !req.payload.is_empty() && (req.payload[0] & 0x0c) == 0x00 {
                    return Err(());
                }
                self.inner.tx_80211(req)
            }
            fn tx_ampdu_batch(
                &mut self,
                reqs: &[TxFrameRequest<'_>],
                _: u8,
                flags: u8,
                crypto_key_slot: u8,
                rate: u32,
                _: usize,
            ) -> Result<(), ()> {
                if self.fail_ampdu_batch {
                    return Err(());
                }
                self.batches_sent += 1;
                for r in reqs {
                    self.inner.tx_queue.push(SimTxItem {
                        payload: r.payload.to_vec(),
                        rate,
                        flags,
                        crypto_key_slot,
                        tx_retries_limit: r.tx_retries_limit,
                    });
                }
                Ok(())
            }
            fn rx_to_netif(&mut self, i: ffi::sys::rs_mac_interface_type_t, e: &[u8]) -> Result<(), ()> { self.inner.rx_to_netif(i, e) }
            fn mark_iface_up(&mut self, i: ffi::sys::rs_mac_interface_type_t) { self.inner.mark_iface_up(i) }
            fn mark_iface_down(&mut self, i: ffi::sys::rs_mac_interface_type_t) { self.inner.mark_iface_down(i) }
            fn change_channel_ex(&mut self, c: u8, b: ChannelBandwidth) { self.inner.change_channel_ex(c, b) }
            fn set_operating_mode(&mut self, m: OperatingMode) { self.inner.set_operating_mode(m) }
            fn filters_set_scanning(&mut self, s: u8, m: &MacAddr) { self.inner.filters_set_scanning(s, m) }
            fn filters_set_client(&mut self, s: u8, m: &MacAddr, b: &MacAddr) { self.inner.filters_set_client(s, m, b) }
            fn filters_set_ap(&mut self, s: u8, m: &MacAddr) { self.inner.filters_set_ap(s, m) }
            fn filters_set_mesh(&mut self, s: u8, m: &MacAddr) { self.inner.filters_set_mesh(s, m) }
            fn hw_crypto_set_key(&mut self, s: u8, m: &MacAddr, c: KeyCipher, k: &[u8; 16], p: bool) -> bool { self.inner.hw_crypto_set_key(s, m, c, k, p) }
            fn hw_crypto_clear_key(&mut self, s: u8) { self.inner.hw_crypto_clear_key(s) }
            fn hw_ba_rx_setup(&mut self, m: &MacAddr, t: u8, s: u16, w: u8) -> bool { self.inner.hw_ba_rx_setup(m, t, s, w) }
            fn hw_ba_rx_setup_vif(&mut self, v: u8, m: &MacAddr, t: u8, s: u16, w: u8) -> bool { self.inner.hw_ba_rx_setup_vif(v, m, t, s, w) }
            fn hw_ba_rx_teardown(&mut self, m: &MacAddr, t: u8) { self.inner.hw_ba_rx_teardown(m, t) }
            fn get_iface_mac(&self, i: ffi::sys::rs_mac_interface_type_t) -> MacAddr { self.inner.get_iface_mac(i) }
            fn post_wifi_event(&mut self, e: i32, d: &[u8]) { self.inner.post_wifi_event(e, d) }
            fn notify_coex_tbtt(&mut self) { self.inner.notify_coex_tbtt() }
            fn log(&self, l: u8, t: &str, m: &str) { self.inner.log(l, t, m) }
        }

        let mut n0: std::boxed::Box<MeshNode<GatedIo>> = unsafe {
            let layout = std::alloc::Layout::new::<MeshNode<GatedIo>>();
            let ptr = std::alloc::alloc_zeroed(layout) as *mut MeshNode<GatedIo>;
            std::boxed::Box::from_raw(ptr)
        };
        let mut n1: std::boxed::Box<MeshNode<SimIo>> = unsafe {
            let layout = std::alloc::Layout::new::<MeshNode<SimIo>>();
            let ptr = std::alloc::alloc_zeroed(layout) as *mut MeshNode<SimIo>;
            std::boxed::Box::from_raw(ptr)
        };
        let mut io0 = GatedIo {
            inner: SimIo::new(mac0, 711),
            fail_mgmt_tx: false,
            fail_ampdu_batch: false,
            batches_sent: 0,
        };
        let mut io1 = SimIo::new(mac1, 722);
        let mut cfg0 = make_mesh_cfg(true, MeshRootMode::NonRoot);
        cfg0.hw_crypto_mesh_data = false;
        cfg0.pmf_required = false;
        let mut cfg1 = make_mesh_cfg(true, MeshRootMode::NonRoot);
        cfg1.hw_crypto_mesh_data = false;
        // Reproduce OpenWrt `mesh2g` (`ieee80211w=default` -> RSN `MFPC=0` -> `pmf_active=false`,
        // while `WLAN_STA_MFP` still requires pairwise MTK CCMP on Category 3 BlockAck frames).
        cfg1.pmf_enabled = false;
        cfg1.pmf_required = false;
        assert!(n0.init(cfg0, mac0, 1_000, &mut io0));
        assert!(n1.init(cfg1, mac1, 1_000, &mut io1));

        let mut t = 2_000i64;
        for _ in 0..12 {
            n0.tick(t, &mut io0);
            n1.tick(t, &mut io1);
            for f in io1.tx_queue.drain(..).collect::<std::vec::Vec<_>>() {
                n0.on_rx_frame(&f.payload, &default_rx_meta(1), RxCryptoStatus::None, t + 200, &mut io0);
            }
            for f in io0.inner.tx_queue.drain(..).collect::<std::vec::Vec<_>>() {
                n1.on_rx_frame(&f.payload, &default_rx_meta(1), RxCryptoStatus::None, t + 400, &mut io1);
            }
            if n0.peering.is_estab(&mac1) && n1.peering.is_estab(&mac0) {
                break;
            }
            t += 120_000;
        }
        assert!(n0.peering.is_estab(&mac1));
        assert!(n1.peering.is_estab(&mac0));

        // 1) Simulate Slot-0 collision having prevented initial ADDBA: reset BA to Idle,
        //    verify `fail_mgmt_tx = true` rolls `AddbaSent -> Idle` back with `addba_tx` unchanged,
        //    then once Slot-0 frees (`>= 25 ms` post-Estab), lazy TX initiates ADDBA and `AddbaResp`
        //    from `n1` sets `amsdu_supported = true` and establishes TX BA!
        n0.ba.remove_peer(&mac1);
        n1.ba.remove_peer(&mac0);
        n0.last_addba_attempt_us = [0; MESH_MAX_PEERS];
        n0.addba_attempts = [0; MESH_MAX_PEERS];
        let addba_before = n0.stats().addba_tx;
        t += 50_000;
        io0.fail_mgmt_tx = true;
        assert!(!n0.try_initiate_peer_addba(mac1, true, t, &mut io0));
        assert_eq!(n0.ba.tx_state(&mac1, 0), TxBaState::Idle);
        assert_eq!(n0.stats().addba_tx, addba_before);

        io0.fail_mgmt_tx = false;
        io0.inner.tx_queue.clear();
        io1.tx_queue.clear();
        assert!(n0.on_tx_ethernet(&make_eth(mac1, mac0, 0x0800, b"trigger-addba"), t + 1_000, &mut io0));
        assert_eq!(n0.ba.tx_state(&mac1, 0), TxBaState::AddbaSent);
        assert_eq!(n0.stats().addba_tx, addba_before + 1);

        // Deliver AddbaReq to n1 -> verify Category 3 BlockAck frames are ALWAYS sent
        // CCMP-protected (`hdr.protected_frame == true`) under SAE even when peer RSN IE
        // has `MFPC = 0` (`pmf_active == false`), verify unprotected BlockAck Action frames
        // are rejected under SAE (`pmf_errors`), and verify `n1` responds with CCMP-protected
        // `AddbaResp` (`amsdu_supported == true`) -> `n0` `TxBaState::Established`!
        assert!(!n0.peering.find_peer(&mac1).unwrap().pmf_active);
        assert!(!n1.peering.find_peer(&mac0).unwrap().pmf_active);

        let mut unprot_ba = [0u8; 64];
        let unprot_len = {
            let mut w = BufWriter::new(&mut unprot_ba);
            BlockAckAction::AddbaReq {
                dialog_token: 77,
                ba_param_set: encode_ba_param_set(false, true, 0, 8),
                timeout: 0,
                starting_seq_ctrl: encode_ssc(0),
            }
            .build(&mut w, mac1, mac0, mac0, 99)
            .unwrap();
            w.len()
        };
        let pmf_err_before = n1.hwmp.stats.pmf_errors;
        n1.on_rx_frame(
            &unprot_ba[..unprot_len],
            &default_rx_meta(1),
            RxCryptoStatus::None,
            t + 1_200,
            &mut io1,
        );
        assert_eq!(n1.hwmp.stats.pmf_errors, pmf_err_before + 1);
        assert_eq!(n1.ba.rx_state(&mac0, 0), RxBaState::Idle);
        assert!(io1.tx_queue.is_empty());

        let mut saw_prot_addba_req = false;
        for f in io0.inner.tx_queue.drain(..).collect::<std::vec::Vec<_>>() {
            if let Ok((hdr, _hlen)) = MacHeader::parse(&f.payload) {
                if hdr.frame_type == crate::frame::FrameType::Mgmt && hdr.subtype == FC_STYPE_ACTION {
                    assert!(
                        hdr.protected_frame,
                        "Category 3 BlockAck ADDBA Request must be MTK CCMP-protected under SAE even when pmf_active == false"
                    );
                    saw_prot_addba_req = true;
                }
            }
            n1.on_rx_frame(&f.payload, &default_rx_meta(1), RxCryptoStatus::None, t + 1_500, &mut io1);
        }
        assert!(saw_prot_addba_req);
        let resp_check = n1.ba.handle_addba_request(mac0, 1, 9, 0, 8, 0, t + 1_500);
        assert!(resp_check.amsdu_supported);
        let mut saw_prot_addba_resp = false;
        for f in io1.tx_queue.drain(..).collect::<std::vec::Vec<_>>() {
            if let Ok((hdr, _hlen)) = MacHeader::parse(&f.payload) {
                if hdr.frame_type == crate::frame::FrameType::Mgmt && hdr.subtype == FC_STYPE_ACTION {
                    assert!(
                        hdr.protected_frame,
                        "Category 3 BlockAck ADDBA Response must be MTK CCMP-protected under SAE even when pmf_active == false"
                    );
                    saw_prot_addba_resp = true;
                }
            }
            n0.on_rx_frame(&f.payload, &default_rx_meta(1), RxCryptoStatus::None, t + 2_000, &mut io0);
        }
        assert!(saw_prot_addba_resp);
        assert_eq!(n0.ba.tx_state(&mac1, 0), TxBaState::Established);

        // 2) Fill `n0.ampdu_tx` (`TX_AMPDU_POOL_SIZE` frames) + spill 8 overflow frames while
        //    HW batch TX is backpressured (`fail_ampdu_batch = true`): zero `BA seq` or `CCMP PN`
        //    burned on the 8 spilled frames, and `on_tx_status` flushes + drains all `TX_AMPDU_POOL_SIZE + 8`
        //    frames in strict contiguous sequence order as 8-subframe A-MPDU batches!
        io0.inner.tx_queue.clear();
        io0.batches_sent = 0;
        io0.fail_ampdu_batch = true;
        let seq0 = n0.ba.next_tx_seq(&mac1, 0);
        let pn0 = n0.peering.find_peer(&mac1).unwrap().tx_pn;
        let total = crate::ampdu::TX_AMPDU_POOL_SIZE + 8;
        for i in 0..(total as u8) {
            assert!(n0.on_tx_ethernet(&make_eth(mac1, mac0, 0x0800, &[i; 16]), t + 10_000 + (i as i64), &mut io0));
        }
        assert_eq!(n0.ampdu_tx.queued_count(&mac1, 0), crate::ampdu::TX_AMPDU_POOL_SIZE);
        assert_eq!(n0.fwd.tx_backlog_count(), 8);
        assert_eq!(
            n0.ba.next_tx_seq(&mac1, 0),
            (seq0 + (crate::ampdu::TX_AMPDU_POOL_SIZE as u16)) & 0x0fff
        );
        assert_eq!(
            n0.peering.find_peer(&mac1).unwrap().tx_pn,
            pn0 + (crate::ampdu::TX_AMPDU_POOL_SIZE as u64)
        );

        // Unblock HW batch TX: `on_tx_status` flushes ready batches AND drains `tx_backlog`!
        io0.fail_ampdu_batch = false;
        for step in 0..8 {
            n0.on_tx_status(
                &TxOutcome {
                    peer_mac: mac1,
                    rate: PHY_RATE_MCS7_SGI,
                    flags: ffi::sys::RS_TX_FLAG_AMPDU as u8,
                    retry_count: 0,
                    acked: true,
                    tx_ctx: 0,
                },
                t + 20_000 + step * 500,
                &mut io0,
            );
        }
        assert_eq!(n0.ampdu_tx.queued_count(&mac1, 0), 0);
        assert_eq!(n0.fwd.tx_backlog_count(), 0);
        assert_eq!(io0.batches_sent, total / 8);
        let emitted_seqs: std::vec::Vec<u16> = io0
            .inner
            .tx_queue
            .iter()
            .filter(|item| item.payload.len() >= 24 && (item.payload[0] & 0x0c) == 0x08)
            .map(|item| u16::from_le_bytes([item.payload[22], item.payload[23]]) >> 4)
            .collect();
        let expected_seqs: std::vec::Vec<u16> =
            (0..(total as u16)).map(|k| (seq0 + k) & 0x0fff).collect();
        assert_eq!(emitted_seqs, expected_seqs);
    }
}
