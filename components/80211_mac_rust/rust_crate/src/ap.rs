//! IEEE 802.11 SoftAP MLME and data plane for Open and WPA2-PSK (Milestone M4b).
//!
//! Pure `#![no_std]`, zero heap allocation, supporting up to `MAX_AP_CLIENTS = 8`
//! concurrent stations with unique AIDs `1..=8`, per-client sequence spaces,
//! `ApRsna` 4-way handshake + GTK distribution, hardware CCMP-128 with software
//! fallback, dynamic MCS rate control, A-MPDU / Block Ack, and intra-BSS
//! unicast/multicast forwarding.

#![allow(dead_code)]

use core::marker::PhantomData;

use crate::ampdu::{
    decode_ba_param_set, decode_delba_param_set, decode_ssc, encode_ba_param_set, encode_ssc,
    AmpduTickEvent, BaSessionTable, RxBaState, TxAmpduCollector, DEFAULT_BA_WIN_SIZE,
    HW_BA_RX_SCOREBOARD_WIN_SIZE, MAX_AMPDU_FRAME_LEN,
};
pub use crate::crypto::ReplayWindow;
use crate::crypto::{
    ccmp_decrypt_frame, ccmp_encrypt_frame, fill_random, next_ccmp_pn, CryptoError, Key16, Key32,
    ReplayCounter,
};
use crate::ffi::{self, sys};
use crate::frame::{
    ccmp_parse_hdr, write_hw_ccmp_tx_frame, AssocReqFrame, AssocRespFrame, AuthFrame,
    BeaconFrame, BlockAckAction, BufReader, BufWriter, ControlFrame, DeauthFrame, ExtRatesIe,
    HtCapIe, HtOpIe, LlcSnap, MacHeader, ProbeReqFrame, RsnIe, SecondaryChanOffset, SsidIe,
    SuppRatesIe, TimIe, ACTION_CAT_BLOCK_ACK, AKM_PSK, CAP_ESS, CAP_PRIVACY, CAP_SHORT_PREAMBLE,
    CAP_SHORT_SLOT_TIME, CIPHER_CCMP_128, ETHERTYPE_PAE, FC_STYPE_ACTION, FC_STYPE_ASSOC_REQ,
    FC_STYPE_AUTH, FC_STYPE_DATA, FC_STYPE_DEAUTH, FC_STYPE_DISASSOC, FC_STYPE_NULLFUNC,
    FC_STYPE_PROBE_REQ, FC_STYPE_QOS_DATA, FC_STYPE_QOS_NULL, FC_STYPE_REASSOC_REQ, FC_TYPE_CTRL,
    FC_TYPE_DATA, FC_TYPE_MGMT,
    QOS_AMSDU_PRESENT, QOS_TID_MASK, REASON_CLASS2_FRAME_FROM_NONAUTH,
    REASON_CLASS3_FRAME_FROM_NONASSOC, REASON_DEAUTH_LEAVING, REASON_DISASSOC_INACTIVITY,
    REASON_INVALID_IE, REASON_MIC_FAILURE, REASON_UNSPECIFIED, STATUS_SUCCESS,
    STATUS_UNSPECIFIED_FAILURE,
};
use crate::rate::{bcast_rate, mgmt_rate, PeerRateCaps, PeerRateTable, DEFAULT_LINK_FAIL_THRESHOLD};
use crate::rsna::{
    derive_wpa2_pmk, ApRsna, ApRsnaOutput, ApRsnaState, GtkKey, IgtkKey, Ptk, RsnaAkm, RsnaError,
};
use crate::sta::{extract_ht_rate_caps, BaRxScratch};
use crate::types::{
    AuthMode, ChannelBandwidth, KeyCipher, MacAddr, MacBackendIo, OpenMacConfig, RxCryptoStatus,
    RxFrameMeta, TxFrameRequest, TxOutcome, BROADCAST_MAC, RS_CRYPTO_KEY_SLOT_NONE_U8, ZERO_MAC,
};

pub const MAX_AP_CLIENTS: usize = 8;
pub const AP_MAX_PAYLOAD_LEN: usize = 1520;
#[cfg(openmac_target_esp32s3)]
pub const PS_POOL_SIZE: usize = 64;
#[cfg(not(openmac_target_esp32s3))]
pub const PS_POOL_SIZE: usize = 16;
const PS_DRAIN_BATCH_LIMIT: usize = 32;
const PS_RACE_GUARD_US: i64 = 30_000;
const AP_UNICAST_DATA_TX_RETRIES: u8 = 10;
const AP_RX_PLAIN_BUF_LEN: usize = 3904;
const FRAGATTACKS_RFC1042_DA: MacAddr = [0xaa, 0xaa, 0x03, 0x00, 0x00, 0x00];

const CLIENT_IDLE_TIMEOUT_US: i64 = 60_000_000;
const HANDSHAKE_RETRY_US: i64 = 500_000;
const HANDSHAKE_MAX_RETRIES: u8 = 5;
const AMPDU_FLUSH_AGE_US: i64 = 2_000;
pub const PS_QUEUE_EXPIRE_US: i64 = 2_000_000;

const SUPP_RATES_B: [u8; 4] = [0x82, 0x84, 0x8B, 0x96];
const EXT_RATES_G: [u8; 8] = [0x0C, 0x12, 0x18, 0x24, 0x30, 0x48, 0x60, 0x6C];

// ESP-IDF `wifi_event_t` numeric IDs.
pub const WIFI_EVENT_AP_START: i32 = 12;
pub const WIFI_EVENT_AP_STOP: i32 = 13;
pub const WIFI_EVENT_AP_STACONNECTED: i32 = 14;
pub const WIFI_EVENT_AP_STADISCONNECTED: i32 = 15;
pub const WIFI_EVENT_AP_WRONG_PASSWORD: i32 = 47;

// IEEE 802.11 status codes used by SoftAP.
const STATUS_AP_TOO_MANY_STAS: u16 = 17;
const STATUS_INVALID_AKMP: u16 = 43;
const STATUS_UNSUPPORTED_AUTH_ALG: u16 = 13;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct WifiEventApStaConnected {
    pub mac: [u8; 6],
    pub aid: u8,
    pub is_mesh_child: bool,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct WifiEventApStaDisconnected {
    pub mac: [u8; 6],
    pub aid: u8,
    pub is_mesh_child: bool,
    pub reason: u16,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct WifiEventApWrongPassword {
    pub mac: [u8; 6],
}

fn struct_as_bytes<T: Copy>(val: &T) -> &[u8] {
    unsafe {
        core::slice::from_raw_parts((val as *const T) as *const u8, core::mem::size_of::<T>())
    }
}

#[inline]
fn is_mcast_mac(mac: &MacAddr) -> bool {
    (mac[0] & 0x01) != 0
}

#[derive(Debug, Clone)]
pub struct ApConfig {
    pub own_mac: MacAddr,
    pub hw_filter_slot: u8,
    pub hw_crypto_slot_base: u8,
    pub netif_iface: sys::rs_mac_interface_type_t,
    pub ssid: [u8; 32],
    pub ssid_len: usize,
    pub passphrase: [u8; 64],
    pub passphrase_len: usize,
    pub auth_mode: AuthMode,
    pub beacon_interval_tu: u16,
    pub max_connections: u8,
    pub ssid_hidden: bool,
    pub channel: u8,
    pub bandwidth: ChannelBandwidth,
    pub ht_enabled: bool,
    pub ampdu_enabled: bool,
    /// Accept incoming `ADDBA Request` frames from associated clients.
    /// Set `false` in `MeshAp` so peers send single-MPDU HW-ACKed uplink frames
    /// without arming ESP32-S3's dual-VIF `WIFI_MAC_RX_AGG_CTRL` bit 27, while
    /// keeping outbound TX A-MPDU (`ampdu_enabled`) active on downlink.
    pub ampdu_rx_enabled: bool,
    /// Arm the hardware RX BlockAck engine for accepted ADDBA sessions.
    pub ampdu_rx_hw: bool,
    pub hw_crypto_enabled: bool,
    pub ba_win_size: u8,
    pub link_fail_threshold: u8,
}

impl Drop for ApConfig {
    fn drop(&mut self) {
        ffi::zeroize_bytes(&mut self.passphrase);
    }
}

impl Default for ApConfig {
    fn default() -> Self {
        Self {
            own_mac: ZERO_MAC,
            hw_filter_slot: 1,
            hw_crypto_slot_base: 0,
            netif_iface: sys::rs_mac_interface_type_t::AP_2_MAC_INTERFACE_TYPE,
            ssid: [0; 32],
            ssid_len: 0,
            passphrase: [0; 64],
            passphrase_len: 0,
            auth_mode: AuthMode::Open,
            beacon_interval_tu: 100,
            max_connections: MAX_AP_CLIENTS as u8,
            ssid_hidden: false,
            channel: 1,
            bandwidth: ChannelBandwidth::Bw20,
            ht_enabled: true,
            ampdu_enabled: true,
            ampdu_rx_enabled: true,
            ampdu_rx_hw: true,
            hw_crypto_enabled: true,
            ba_win_size: DEFAULT_BA_WIN_SIZE,
            link_fail_threshold: DEFAULT_LINK_FAIL_THRESHOLD,
        }
    }
}

impl ApConfig {
    pub fn from_runtime(c: &OpenMacConfig, own_mac: MacAddr, is_apsta: bool) -> Self {
        Self {
            own_mac,
            hw_filter_slot: if is_apsta { 1 } else { 0 },
            hw_crypto_slot_base: if is_apsta { 1 } else { 0 },
            netif_iface: sys::rs_mac_interface_type_t::AP_2_MAC_INTERFACE_TYPE,
            ssid: c.ap_ssid,
            ssid_len: c.ap_ssid_len.min(32),
            passphrase: c.ap_passphrase,
            passphrase_len: c.ap_passphrase_len.min(64),
            auth_mode: c.ap_auth_mode,
            beacon_interval_tu: if c.ap_beacon_interval_tu == 0 {
                100
            } else {
                c.ap_beacon_interval_tu
            },
            max_connections: c.ap_max_connections.clamp(1, MAX_AP_CLIENTS as u8),
            ssid_hidden: c.ap_ssid_hidden,
            channel: c.channel.clamp(1, 13),
            bandwidth: c.bandwidth,
            ht_enabled: c.ht_enabled,
            ampdu_enabled: c.ampdu_enabled,
            ampdu_rx_enabled: true,
            ampdu_rx_hw: true,
            hw_crypto_enabled: c.hw_crypto_enabled,
            ba_win_size: DEFAULT_BA_WIN_SIZE,
            link_fail_threshold: DEFAULT_LINK_FAIL_THRESHOLD,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApClientState {
    Idle,
    Authenticated,
    Associated,
    Authorized,
}

pub struct ApClient {
    pub in_use: bool,
    pub mac: MacAddr,
    pub aid: u16,
    pub state: ApClientState,
    pub mgmt_seq: u16,
    pub rsna: Option<ApRsna>,
    pub ptk: Option<Ptk>,
    pub hw_key_slot: Option<u8>,
    pub tx_pn: u64,
    pub rx_replay: [ReplayWindow; 16],
    pub mgmt_tx_pn: u64,
    pub mgmt_rx_replay: ReplayCounter,
    pub pmf_active: bool,
    pub ps_mode: bool,
    pub pending_ampdu_bar: bool,
    pub last_ps_enter_us: i64,
    pub rate_caps: PeerRateCaps,
    pub last_seen_us: i64,
    pub last_rssi: i8,
    pub handshake_last_tx_us: i64,
    pub handshake_retries: u8,
}

impl ApClient {
    pub const fn empty() -> Self {
        Self {
            in_use: false,
            mac: ZERO_MAC,
            aid: 0,
            state: ApClientState::Idle,
            mgmt_seq: 0,
            rsna: None,
            ptk: None,
            hw_key_slot: None,
            tx_pn: 0,
            rx_replay: [ReplayWindow::new(); 16],
            mgmt_tx_pn: 0,
            mgmt_rx_replay: ReplayCounter::new(),
            pmf_active: false,
            ps_mode: false,
            pending_ampdu_bar: false,
            last_ps_enter_us: 0,
            rate_caps: PeerRateCaps {
                ht_capable: false,
                ht40_capable: false,
                sgi_20: false,
                sgi_40: false,
            },
            last_seen_us: 0,
            last_rssi: -90,
            handshake_last_tx_us: 0,
            handshake_retries: 0,
        }
    }

    pub fn reset(&mut self) {
        *self = Self::empty();
    }

    fn next_mgmt_seq(&mut self) -> u16 {
        let s = self.mgmt_seq;
        self.mgmt_seq = (self.mgmt_seq + 1) & 0x0FFF;
        s
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ApStats {
    pub beacons_tx: u32,
    pub probe_resp_tx: u32,
    pub auth_rx: u32,
    pub assoc_rx: u32,
    pub eapol_tx: u32,
    pub eapol_rx: u32,
    pub tx_data: u32,
    pub rx_data: u32,
    pub intra_bss_fwd: u32,
    pub rx_decrypt_errors: u32,
    /// Data MPDUs addressed to this BSS that reached `deliver_data_mpdu`
    /// (after header/type/addr checks, before client lookup and decryption).
    pub rx_mpdu_seen: u32,
    /// Dropped by the hardware MIC-error status before software decryption.
    pub dec_err_hw_mic: u32,
    /// Protected frame from a client that is not (yet) Authorized.
    pub dec_err_unauth: u32,
    /// Truncated frame or unparseable CCMP header.
    pub dec_err_short: u32,
    /// Replay-window rejection (currently a silent drop; now counted).
    pub dec_err_replay: u32,
    /// Client PTK/TX key not installed for software decryption.
    pub dec_err_nokey: u32,
    /// Software CCMP MIC verification failure.
    pub dec_err_mic: u32,
    /// ADDBA accepted in software but the hardware RX BlockAck engine
    /// refused to arm the session (A-MPDU reassembly unavailable for that peer).
    pub ba_hw_setup_fail: u32,
    pub wrong_password_events: u32,
    pub addba_tx: u32,
    pub addba_rx: u32,
    pub ba_rx_reordered: u32,
}

/// Drop-free, zero-initialisable buffered unicast frame for a sleeping (`PM=1`) client.
#[derive(Clone, Copy)]
struct PsBufferedFrame {
    in_use: bool,
    client_idx: u8,
    ethertype: u16,
    len: u16,
    da: MacAddr,
    sa: MacAddr,
    order: u32,
    queued_us: i64,
    data: [u8; AP_MAX_PAYLOAD_LEN],
}

impl PsBufferedFrame {
    const fn empty() -> Self {
        Self {
            in_use: false,
            client_idx: 0,
            ethertype: 0,
            len: 0,
            da: ZERO_MAC,
            sa: ZERO_MAC,
            order: 0,
            queued_us: 0,
            data: [0u8; AP_MAX_PAYLOAD_LEN],
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UnicastEmitOutcome {
    Sent,
    AmpduBackpressured,
    Failed,
}

#[inline]
const fn ps_order_older(a: u32, b: u32) -> bool {
    a != b && b.wrapping_sub(a) < 0x8000_0000
}

/// Compact SoftAP MLME & data engine (shares `PeerRateTable`, `BaSessionTable`,
/// and `TxAmpduCollector` when hosted inside `MacRuntime`, or owned by `ApNode`).
pub struct ApCore<IO: MacBackendIo> {
    pub cfg: ApConfig,
    pub active: bool,
    pub clients: [ApClient; MAX_AP_CLIENTS],
    ps_pool: [PsBufferedFrame; PS_POOL_SIZE],
    ps_order_seq: u32,
    pub external_tim_mask: u8,
    rx_plain_buf: [u8; AP_RX_PLAIN_BUF_LEN],
    pmk: Option<Key32>,
    gtk: GtkKey,
    gtk_tx_pn: u64,
    igtk: IgtkKey,
    rsn_ie_raw: [u8; 64],
    rsn_ie_len: usize,
    bcast_seq: u16,
    mgmt_seq: u16,
    dtim_count: u8,
    dtim_period: u8,
    next_beacon_us: i64,
    pub stats: ApStats,
    _io: PhantomData<IO>,
}

impl<IO: MacBackendIo> ApCore<IO> {
    pub const fn empty() -> Self {
        const EMPTY_CLIENT: ApClient = ApClient::empty();
        const EMPTY_PS: PsBufferedFrame = PsBufferedFrame::empty();
        Self {
            cfg: ApConfig {
                own_mac: ZERO_MAC,
                hw_filter_slot: 1,
                hw_crypto_slot_base: 0,
                netif_iface: sys::rs_mac_interface_type_t::AP_2_MAC_INTERFACE_TYPE,
                ssid: [0; 32],
                ssid_len: 0,
                passphrase: [0; 64],
                passphrase_len: 0,
                auth_mode: AuthMode::Open,
                beacon_interval_tu: 100,
                max_connections: MAX_AP_CLIENTS as u8,
                ssid_hidden: false,
                channel: 1,
                bandwidth: ChannelBandwidth::Bw20,
                ht_enabled: true,
                ampdu_enabled: true,
                ampdu_rx_enabled: true,
                ampdu_rx_hw: true,
                hw_crypto_enabled: true,
                ba_win_size: DEFAULT_BA_WIN_SIZE,
                link_fail_threshold: DEFAULT_LINK_FAIL_THRESHOLD,
            },
            active: false,
            clients: [EMPTY_CLIENT; MAX_AP_CLIENTS],
            ps_pool: [EMPTY_PS; PS_POOL_SIZE],
            ps_order_seq: 0,
            external_tim_mask: 0,
            rx_plain_buf: [0u8; AP_RX_PLAIN_BUF_LEN],
            pmk: None,
            gtk: GtkKey {
                key_id: 1,
                tx: false,
                key: Key16::zeroed(),
            },
            gtk_tx_pn: 0,
            igtk: IgtkKey {
                key_id: 4,
                ipn: [0; 6],
                key: Key16::zeroed(),
            },
            rsn_ie_raw: [0; 64],
            rsn_ie_len: 0,
            bcast_seq: 0,
            mgmt_seq: 0,
            dtim_count: 0,
            dtim_period: 1,
            next_beacon_us: 0,
            stats: ApStats {
                beacons_tx: 0,
                probe_resp_tx: 0,
                auth_rx: 0,
                assoc_rx: 0,
                eapol_tx: 0,
                eapol_rx: 0,
                tx_data: 0,
                rx_data: 0,
                intra_bss_fwd: 0,
                rx_decrypt_errors: 0,
                rx_mpdu_seen: 0,
                dec_err_hw_mic: 0,
                dec_err_unauth: 0,
                dec_err_short: 0,
                dec_err_replay: 0,
                dec_err_nokey: 0,
                dec_err_mic: 0,
                ba_hw_setup_fail: 0,
                wrong_password_events: 0,
                addba_tx: 0,
                addba_rx: 0,
                ba_rx_reordered: 0,
            },
            _io: PhantomData,
        }
    }

    pub fn init(&mut self, cfg: ApConfig, now_us: i64, rates: &mut PeerRateTable) {
        self.cfg = cfg;
        self.active = false;
        for c in &mut self.clients {
            c.reset();
        }
        for slot in &mut self.ps_pool {
            slot.in_use = false;
            slot.len = 0;
        }
        self.ps_order_seq = 0;
        self.external_tim_mask = 0;
        self.pmk = None;
        self.gtk = GtkKey {
            key_id: 1,
            tx: false,
            key: Key16::zeroed(),
        };
        self.gtk_tx_pn = 0;
        self.igtk = IgtkKey {
            key_id: 4,
            ipn: [0; 6],
            key: Key16::zeroed(),
        };
        self.rsn_ie_len = 0;
        self.bcast_seq = 0;
        self.mgmt_seq = 0;
        self.dtim_count = 0;
        self.dtim_period = 1;
        self.next_beacon_us = now_us;
        self.stats = ApStats::default();
        rates.set_link_fail_threshold(self.cfg.link_fail_threshold);
    }

    pub fn update_config(&mut self, cfg: ApConfig, rates: &mut PeerRateTable) {
        self.cfg = cfg;
        rates.set_link_fail_threshold(self.cfg.link_fail_threshold);
        if self.active {
            let _ = self.prepare_security_material_only();
        }
    }

    pub fn on_channel_changed(&mut self, channel: u8, bandwidth: ChannelBandwidth, now_us: i64) {
        self.cfg.channel = channel.clamp(1, 13);
        self.cfg.bandwidth = bandwidth;
        self.next_beacon_us = now_us;
    }

    #[inline]
    pub fn offset_next_beacon_us(&mut self, delta_us: i64) {
        self.next_beacon_us = self.next_beacon_us.saturating_add(delta_us);
    }

    #[inline]
    pub fn ensure_min_next_beacon_us(&mut self, min_us: i64) {
        if self.next_beacon_us < min_us {
            self.next_beacon_us = min_us;
        }
    }

    fn prepare_security_material_only(&mut self) -> bool {
        if self.cfg.auth_mode == AuthMode::Open {
            self.pmk = None;
            self.rsn_ie_len = 0;
            return true;
        }
        let ssid = &self.cfg.ssid[..self.cfg.ssid_len];
        let pass = &self.cfg.passphrase[..self.cfg.passphrase_len];
        let Ok(pmk) = derive_wpa2_pmk(pass, ssid) else {
            return false;
        };
        self.pmk = Some(pmk);

        let rsn = RsnIe::wpa2_psk(true, false);
        let mut w = BufWriter::new(&mut self.rsn_ie_raw);
        if rsn.write(&mut w).is_err() {
            return false;
        }
        self.rsn_ie_len = w.len();
        true
    }

    pub fn start<B: MacBackendIo>(&mut self, now_us: i64, io: &mut B, set_channel: bool) -> bool {
        if !self.prepare_security_material_only() {
            return false;
        }
        let mut gtk_bytes = [0u8; 16];
        if io.fill_random(&mut gtk_bytes).is_err() && fill_random(&mut gtk_bytes).is_err() {
            return false;
        }
        self.gtk = GtkKey {
            key_id: 1,
            tx: false,
            key: Key16::new(gtk_bytes),
        };
        ffi::zeroize_bytes(&mut gtk_bytes);
        let mut igtk_bytes = [0u8; 16];
        if io.fill_random(&mut igtk_bytes).is_err() && fill_random(&mut igtk_bytes).is_err() {
            return false;
        }
        self.igtk = IgtkKey {
            key_id: 4,
            ipn: [0; 6],
            key: Key16::new(igtk_bytes),
        };
        ffi::zeroize_bytes(&mut igtk_bytes);
        self.gtk_tx_pn = 0;

        self.active = true;
        self.next_beacon_us = now_us;

        if set_channel {
            io.change_channel_ex(self.cfg.channel, self.cfg.bandwidth);
        }
        io.filters_set_ap(self.cfg.hw_filter_slot, &self.cfg.own_mac);
        io.mark_iface_up(self.cfg.netif_iface);
        io.post_wifi_event(WIFI_EVENT_AP_START, &[]);
        true
    }

    pub fn stop<B: MacBackendIo>(
        &mut self,
        now_us: i64,
        io: &mut B,
        rates: &mut PeerRateTable,
        ba: &mut BaSessionTable,
        ampdu_tx: &mut TxAmpduCollector,
    ) {
        if !self.active {
            return;
        }
        for idx in 0..MAX_AP_CLIENTS {
            if self.clients[idx].in_use {
                let mac = self.clients[idx].mac;
                self.remove_client_idx(idx, REASON_DEAUTH_LEAVING, true, now_us, io, rates, ba, ampdu_tx);
                let _ = mac;
            }
        }
        self.active = false;
        self.pmk = None;
        for slot in &mut self.ps_pool {
            slot.in_use = false;
            slot.len = 0;
        }
        io.mark_iface_down(self.cfg.netif_iface);
        io.post_wifi_event(WIFI_EVENT_AP_STOP, &[]);
    }

    pub fn authorized_count(&self) -> usize {
        self.clients
            .iter()
            .filter(|c| c.in_use && c.state == ApClientState::Authorized)
            .count()
    }

    pub fn active_client_count(&self) -> usize {
        self.clients.iter().filter(|c| c.in_use).count()
    }

    pub fn find_client(&self, mac: &MacAddr) -> Option<&ApClient> {
        self.clients.iter().find(|c| c.in_use && c.mac == *mac)
    }

    fn find_client_idx(&self, mac: &MacAddr) -> Option<usize> {
        self.clients.iter().position(|c| c.in_use && c.mac == *mac)
    }

    fn find_or_alloc_client(&mut self, mac: &MacAddr) -> Option<usize> {
        if let Some(idx) = self.find_client_idx(mac) {
            return Some(idx);
        }
        let max_conn = (self.cfg.max_connections as usize).clamp(1, MAX_AP_CLIENTS);
        if self.active_client_count() >= max_conn {
            return None;
        }
        for idx in 0..MAX_AP_CLIENTS {
            if !self.clients[idx].in_use {
                self.clients[idx].reset();
                self.clients[idx].in_use = true;
                self.clients[idx].mac = *mac;
                // Strictly unique AID in 1..=MAX_AP_CLIENTS mapped to slot index.
                self.clients[idx].aid = (idx + 1) as u16;
                return Some(idx);
            }
        }
        None
    }

    fn next_bcast_seq(&mut self) -> u16 {
        let s = self.bcast_seq;
        self.bcast_seq = (self.bcast_seq + 1) & 0x0FFF;
        s
    }

    fn ps_free_client(&mut self, client_idx: usize) {
        self.external_tim_mask &= !(1u8 << (client_idx & 7));
        for slot in &mut self.ps_pool {
            if slot.in_use && slot.client_idx as usize == client_idx {
                slot.in_use = false;
                slot.len = 0;
            }
        }
    }

    pub fn ps_has_queued_for_client(&self, client_idx: usize) -> bool {
        self.ps_pool
            .iter()
            .any(|s| s.in_use && s.client_idx as usize == client_idx)
    }

    pub fn ps_queued_for_mac(&self, mac: &MacAddr) -> usize {
        self.find_client_idx(mac)
            .map_or(0, |idx| self.ps_queued_count(idx))
    }

    /// Returns `true` when at least one authorised awake (`!ps_mode`) client still
    /// has buffered frames in `ps_pool` awaiting paced drain on `tick()`.
    pub fn has_awake_ps_pending(&self) -> bool {
        if !self.active {
            return false;
        }
        for slot in &self.ps_pool {
            if !slot.in_use {
                continue;
            }
            let idx = slot.client_idx as usize;
            if idx < MAX_AP_CLIENTS
                && self.clients[idx].in_use
                && self.clients[idx].state == ApClientState::Authorized
                && !self.clients[idx].ps_mode
            {
                return true;
            }
        }
        false
    }

    /// Returns `true` when `mac` is an active client currently in 802.11 power-save (`PM=1`).
    #[inline]
    pub fn is_ap_client_sleeping(&self, mac: &MacAddr) -> bool {
        self.active
            && self
                .find_client(mac)
                .is_some_and(|c| c.state == ApClientState::Authorized && c.ps_mode)
    }

    /// Refreshes `last_seen_us`, `last_rssi`, and rate-table RSSI when `MacRuntime`
    /// serves a `PS-Poll` frame directly from its pre-encrypted `tx_sw_q_ap` ring.
    pub fn note_client_rx_activity(
        &mut self,
        mac: &MacAddr,
        rssi: i8,
        now_us: i64,
        rates: &mut PeerRateTable,
    ) {
        if let Some(idx) = self.find_client_idx(mac) {
            self.clients[idx].last_seen_us = now_us;
            self.clients[idx].last_rssi = rssi;
            rates.update_rx_rssi(mac, rssi, now_us);
        }
    }

    fn ps_queued_count(&self, client_idx: usize) -> usize {
        self.ps_pool
            .iter()
            .filter(|s| s.in_use && s.client_idx as usize == client_idx)
            .count()
    }

    fn ps_enqueue(
        &mut self,
        client_idx: usize,
        da: MacAddr,
        sa: MacAddr,
        ethertype: u16,
        payload: &[u8],
        now_us: i64,
    ) -> bool {
        if payload.len() > AP_MAX_PAYLOAD_LEN {
            return false;
        }
        let Some(slot_idx) = self.ps_pool.iter().position(|s| !s.in_use) else {
            // Tail-drop when all 64 PS slots are occupied rather than overwriting
            // the oldest queued segment at the head of an in-order TCP window.
            return false;
        };

        self.ps_order_seq = self.ps_order_seq.wrapping_add(1);
        let slot = &mut self.ps_pool[slot_idx];
        slot.in_use = true;
        slot.client_idx = client_idx as u8;
        slot.ethertype = ethertype;
        slot.len = payload.len() as u16;
        slot.da = da;
        slot.sa = sa;
        slot.order = self.ps_order_seq;
        slot.queued_us = now_us;
        slot.data[..payload.len()].copy_from_slice(payload);
        true
    }

    #[allow(clippy::too_many_arguments)]
    fn ps_pop_and_send_one<B: MacBackendIo>(
        &mut self,
        client_idx: usize,
        now_us: i64,
        io: &mut B,
        rates: &mut PeerRateTable,
        ba: &mut BaSessionTable,
        ampdu_tx: &mut TxAmpduCollector,
    ) -> bool {
        let mut oldest_slot: Option<usize> = None;
        let mut oldest_order = 0u32;
        let mut total_for_client = 0usize;

        for (i, slot) in self.ps_pool.iter().enumerate() {
            if slot.in_use && slot.client_idx as usize == client_idx {
                total_for_client += 1;
                if oldest_slot.is_none() || ps_order_older(slot.order, oldest_order) {
                    oldest_slot = Some(i);
                    oldest_order = slot.order;
                }
            }
        }

        let Some(slot_idx) = oldest_slot else {
            return false;
        };
        let remaining = total_for_client.saturating_sub(1);
        let sent = self.transmit_ps_slot_to_client(
            client_idx,
            slot_idx,
            remaining > 0,
            now_us,
            io,
            rates,
            ba,
            ampdu_tx,
        );
        if sent {
            // Free the slot only after TX submission succeeds so transient HW TX
            // slot / smart-frame backpressure never deletes buffered packets.
            self.ps_pool[slot_idx].in_use = false;
            self.ps_pool[slot_idx].len = 0;
        }
        sent
    }

    pub(crate) fn drain_awake_ps_clients<B: MacBackendIo>(
        &mut self,
        now_us: i64,
        io: &mut B,
        rates: &mut PeerRateTable,
        ba: &mut BaSessionTable,
        ampdu_tx: &mut TxAmpduCollector,
    ) {
        if !self.has_awake_ps_pending() {
            return;
        }
        for idx in 0..MAX_AP_CLIENTS {
            if self.clients[idx].in_use
                && self.clients[idx].state == ApClientState::Authorized
                && !self.clients[idx].ps_mode
                && self.ps_queued_count(idx) > 0
            {
                self.ps_drain_all_for_client(idx, now_us, io, rates, ba, ampdu_tx);
            }
        }
    }

    fn ps_drain_all_for_client<B: MacBackendIo>(
        &mut self,
        client_idx: usize,
        now_us: i64,
        io: &mut B,
        rates: &mut PeerRateTable,
        ba: &mut BaSessionTable,
        ampdu_tx: &mut TxAmpduCollector,
    ) {
        let mut sent_count = 0usize;
        while sent_count < PS_DRAIN_BATCH_LIMIT
            && self.ps_pop_and_send_one(client_idx, now_us, io, rates, ba, ampdu_tx)
        {
            sent_count += 1;
        }
        if sent_count > 0 {
            let sta_mac = self.clients[client_idx].mac;
            let _ = ampdu_tx.flush_queue_no_retry(&sta_mac, 0, io);
        }
        self.drain_ready_pending_bars(ba, ampdu_tx, io);
    }

    fn build_tim_ie(&self) -> TimIe {
        self.build_tim_ie_with_ampdu(None)
    }

    fn build_tim_ie_with_ampdu(&self, ampdu_tx: Option<&TxAmpduCollector>) -> TimIe {
        let mut tim = TimIe {
            dtim_count: self.dtim_count,
            dtim_period: self.dtim_period,
            bitmap_control: 0,
            bitmap_len: 1,
            partial_virtual_bitmap: [0u8; crate::frame::TIM_MAX_BITMAP_LEN],
        };
        for slot in &self.ps_pool {
            if !slot.in_use {
                continue;
            }
            let idx = slot.client_idx as usize;
            if idx < MAX_AP_CLIENTS
                && self.clients[idx].in_use
                && self.clients[idx].state == ApClientState::Authorized
            {
                tim.set_aid(self.clients[idx].aid);
            }
        }
        for idx in 0..MAX_AP_CLIENTS {
            if !self.clients[idx].in_use || self.clients[idx].state != ApClientState::Authorized {
                continue;
            }
            let in_ext = (self.external_tim_mask & (1u8 << idx)) != 0;
            let in_ampdu = ampdu_tx.is_some_and(|a| a.has_queued_for_peer(&self.clients[idx].mac));
            if in_ext || in_ampdu {
                tim.set_aid(self.clients[idx].aid);
            }
        }
        tim
    }

    fn send_beacon_or_probe_resp<B: MacBackendIo>(
        &mut self,
        is_probe_resp: bool,
        ra: MacAddr,
        now_us: i64,
        io: &mut B,
        ampdu_tx: Option<&TxAmpduCollector>,
    ) -> bool {
        let ssid_slice = if !is_probe_resp && self.cfg.ssid_hidden {
            &[][..]
        } else {
            &self.cfg.ssid[..self.cfg.ssid_len]
        };
        let Ok(ssid_ie) = SsidIe::from_bytes(ssid_slice) else {
            return false;
        };

        let mut supp = SuppRatesIe::default();
        supp.len = SUPP_RATES_B.len() as u8;
        supp.rates[..SUPP_RATES_B.len()].copy_from_slice(&SUPP_RATES_B);
        let mut ext = ExtRatesIe::default();
        ext.len = EXT_RATES_G.len() as u8;
        ext.rates[..EXT_RATES_G.len()].copy_from_slice(&EXT_RATES_G);

        let mut cap = CAP_ESS | CAP_SHORT_SLOT_TIME | CAP_SHORT_PREAMBLE;
        if self.cfg.auth_mode != AuthMode::Open {
            cap |= CAP_PRIVACY;
        }

        let rsn = if self.cfg.auth_mode != AuthMode::Open {
            Some(RsnIe::wpa2_psk(true, false))
        } else {
            None
        };

        let (ht_cap, ht_op) = if self.cfg.ht_enabled {
            let (hc, sec, bw40) = match self.cfg.bandwidth {
                ChannelBandwidth::Bw40Above if self.cfg.channel <= 9 => {
                    (HtCapIe::esp32_ht40(), SecondaryChanOffset::Above, true)
                }
                ChannelBandwidth::Bw40Below if self.cfg.channel >= 5 => {
                    (HtCapIe::esp32_ht40(), SecondaryChanOffset::Below, true)
                }
                _ => (HtCapIe::esp32_ht20(), SecondaryChanOffset::None, false),
            };
            (Some(hc), Some(HtOpIe::new(self.cfg.channel, sec, bw40)))
        } else {
            (None, None)
        };

        let tim = if !is_probe_resp {
            Some(self.build_tim_ie_with_ampdu(ampdu_tx))
        } else {
            None
        };

        let frame_body = BeaconFrame {
            timestamp: now_us.max(0) as u64,
            beacon_interval: self.cfg.beacon_interval_tu,
            capability: cap,
            ssid: Some(ssid_ie),
            supp_rates: Some(supp),
            ext_rates: Some(ext),
            channel: Some(self.cfg.channel),
            tim,
            rsn,
            rsnx: None,
            ht_cap,
            ht_op,
            csa: None,
            ext_csa: None,
            mesh_id: None,
            mesh_config: None,
            mesh_csa_params: None,
        };

        let seq = self.next_bcast_seq();
        let mut buf = [0u8; 512];
        let len = {
            let mut w = BufWriter::new(&mut buf);
            if frame_body
                .build_with_wmm(
                    &mut w,
                    is_probe_resp,
                    ra,
                    self.cfg.own_mac,
                    self.cfg.own_mac,
                    seq,
                    true,
                )
                .is_err()
            {
                return false;
            }
            w.len()
        };

        let flags = if ra == BROADCAST_MAC {
            sys::RS_TX_FLAG_NO_ACK as u8
        } else {
            sys::RS_TX_FLAG_NONE as u8
        };
        let rate = if !is_probe_resp {
            bcast_rate().phy_rate
        } else {
            mgmt_rate().phy_rate
        };

        let ok = io
            .tx_80211(TxFrameRequest {
                payload: &buf[..len],
                rate,
                flags,
                crypto_key_slot: RS_CRYPTO_KEY_SLOT_NONE_U8,
                tid: 0,
                tx_retries_limit: if ra == BROADCAST_MAC { 1 } else { 7 },
                tx_ctx: 0,
            })
            .is_ok();

        if ok {
            if is_probe_resp {
                self.stats.probe_resp_tx = self.stats.probe_resp_tx.saturating_add(1);
            } else {
                self.stats.beacons_tx = self.stats.beacons_tx.saturating_add(1);
                if self.dtim_period > 1 {
                    self.dtim_count = (self.dtim_count + 1) % self.dtim_period;
                }
            }
        }
        ok
    }

    fn next_mgmt_seq(&mut self) -> u16 {
        let s = self.mgmt_seq;
        self.mgmt_seq = (self.mgmt_seq + 1) & 0x0FFF;
        s
    }

    fn send_mgmt_to_client<B: MacBackendIo>(&mut self, idx: usize, plain_frame: &[u8], io: &mut B) -> bool {
        if !self.clients[idx].in_use || plain_frame.len() < 24 {
            return false;
        }
        if self.clients[idx].pmf_active && self.clients[idx].state == ApClientState::Authorized {
            if let Some(ref ptk) = self.clients[idx].ptk {
                let tk = ptk.tk.clone();
                let Some(pn) = next_ccmp_pn(&mut self.clients[idx].mgmt_tx_pn) else {
                    return false;
                };
                let mut enc = [0u8; 256];
                let Ok(enc_len) = ccmp_encrypt_frame(
                    &tk,
                    pn,
                    0,
                    &plain_frame[..24],
                    &plain_frame[24..],
                    &mut enc,
                ) else {
                    return false;
                };
                return io
                    .tx_80211(TxFrameRequest {
                        payload: &enc[..enc_len],
                        rate: mgmt_rate().phy_rate,
                        flags: sys::RS_TX_FLAG_NONE as u8,
                        crypto_key_slot: RS_CRYPTO_KEY_SLOT_NONE_U8,
                        tid: 0,
                        tx_retries_limit: 7,
                        tx_ctx: 0,
                    })
                    .is_ok();
            }
        }
        io.tx_80211(TxFrameRequest {
            payload: plain_frame,
            rate: mgmt_rate().phy_rate,
            flags: sys::RS_TX_FLAG_NONE as u8,
            crypto_key_slot: RS_CRYPTO_KEY_SLOT_NONE_U8,
            tid: 0,
            tx_retries_limit: 7,
            tx_ctx: 0,
        })
        .is_ok()
    }

    fn send_deauth_raw<B: MacBackendIo>(&mut self, sta_mac: MacAddr, seq: u16, reason_code: u16, io: &mut B) {
        let mut buf = [0u8; 64];
        let len = {
            let mut w = BufWriter::new(&mut buf);
            if DeauthFrame::build(
                &mut w,
                false,
                sta_mac,
                self.cfg.own_mac,
                self.cfg.own_mac,
                seq,
                reason_code,
            )
            .is_err()
            {
                return;
            }
            w.len()
        };
        let _ = io.tx_80211(TxFrameRequest {
            payload: &buf[..len],
            rate: mgmt_rate().phy_rate,
            flags: sys::RS_TX_FLAG_NONE as u8,
            crypto_key_slot: RS_CRYPTO_KEY_SLOT_NONE_U8,
            tid: 0,
            tx_retries_limit: 7,
            tx_ctx: 0,
        });
    }

    #[allow(clippy::too_many_arguments)]
    fn remove_client_idx<B: MacBackendIo>(
        &mut self,
        idx: usize,
        reason: u16,
        send_deauth: bool,
        _now_us: i64,
        io: &mut B,
        rates: &mut PeerRateTable,
        ba: &mut BaSessionTable,
        ampdu_tx: &mut TxAmpduCollector,
    ) {
        if !self.clients[idx].in_use {
            return;
        }
        let mac = self.clients[idx].mac;
        let aid = self.clients[idx].aid as u8;
        let was_authorized = self.clients[idx].state == ApClientState::Authorized;

        if send_deauth {
            let seq = self.clients[idx].next_mgmt_seq();
            if self.clients[idx].pmf_active && was_authorized {
                let mut buf = [0u8; 64];
                if let Ok(len) = {
                    let mut w = BufWriter::new(&mut buf);
                    DeauthFrame::build(&mut w, false, mac, self.cfg.own_mac, self.cfg.own_mac, seq, reason)
                        .map(|()| w.len())
                } {
                    let _ = self.send_mgmt_to_client(idx, &buf[..len], io);
                }
            } else {
                self.send_deauth_raw(mac, seq, reason, io);
            }
        }

        if let Some(slot) = self.clients[idx].hw_key_slot.take() {
            io.hw_crypto_clear_key(slot);
        }
        rates.remove_peer(&mac);
        ba.remove_peer(&mac);
        ampdu_tx.remove_peer(&mac);
        io.hw_ba_rx_teardown(&mac, 0);
        self.ps_free_client(idx);

        self.clients[idx].reset();

        if was_authorized {
            let ev = WifiEventApStaDisconnected {
                mac,
                aid,
                is_mesh_child: false,
                reason,
            };
            io.post_wifi_event(WIFI_EVENT_AP_STADISCONNECTED, struct_as_bytes(&ev));
        }
    }

    /// Returns the elapsed microseconds since `sta_mac` was last observed directly
    /// over 802.11 by this SoftAP (`None` if `sta_mac` is not in the client table).
    pub fn client_last_seen_age_us(&self, sta_mac: &MacAddr, now_us: i64) -> Option<u64> {
        let idx = self.find_client_idx(sta_mac)?;
        Some(now_us.saturating_sub(self.clients[idx].last_seen_us).max(0) as u64)
    }

    /// Quietly drop a client entry that has roamed to another AP on the mesh
    /// without emitting a Deauth frame that could disrupt its new association.
    pub fn evict_roamed_client<B: MacBackendIo>(
        &mut self,
        sta_mac: &MacAddr,
        now_us: i64,
        io: &mut B,
        rates: &mut PeerRateTable,
        ba: &mut BaSessionTable,
        ampdu_tx: &mut TxAmpduCollector,
    ) -> bool {
        if let Some(idx) = self.find_client_idx(sta_mac) {
            self.remove_client_idx(idx, REASON_DEAUTH_LEAVING, false, now_us, io, rates, ba, ampdu_tx);
            true
        } else {
            false
        }
    }

    pub fn deauth_sta<B: MacBackendIo>(
        &mut self,
        sta_mac: &MacAddr,
        reason: u16,
        now_us: i64,
        io: &mut B,
        rates: &mut PeerRateTable,
        ba: &mut BaSessionTable,
        ampdu_tx: &mut TxAmpduCollector,
    ) -> bool {
        if *sta_mac == BROADCAST_MAC {
            let mut any = false;
            for idx in 0..MAX_AP_CLIENTS {
                if self.clients[idx].in_use {
                    self.remove_client_idx(idx, reason, true, now_us, io, rates, ba, ampdu_tx);
                    any = true;
                }
            }
            return any;
        }
        if let Some(idx) = self.find_client_idx(sta_mac) {
            self.remove_client_idx(idx, reason, true, now_us, io, rates, ba, ampdu_tx);
            true
        } else {
            false
        }
    }

    fn send_eapol_to_client<B: MacBackendIo>(&mut self, idx: usize, eapol: &[u8], io: &mut B) -> bool {
        if !self.clients[idx].in_use || eapol.len() + 8 > AP_MAX_PAYLOAD_LEN {
            return false;
        }
        let sta_mac = self.clients[idx].mac;
        let seq = self.clients[idx].next_mgmt_seq();
        let hdr = MacHeader::data_3addr(None, false, true, sta_mac, self.cfg.own_mac, self.cfg.own_mac, seq);

        let mut frame = [0u8; 32 + 8 + 384];
        let len = {
            let mut w = BufWriter::new(&mut frame);
            if hdr.write(&mut w).is_err()
                || (LlcSnap {
                    ethertype: ETHERTYPE_PAE,
                })
                .write(&mut w)
                .is_err()
                || w.write_bytes(eapol).is_err()
            {
                return false;
            }
            w.len()
        };

        let ok = io
            .tx_80211(TxFrameRequest {
                payload: &frame[..len],
                rate: mgmt_rate().phy_rate,
                flags: sys::RS_TX_FLAG_NONE as u8,
                crypto_key_slot: RS_CRYPTO_KEY_SLOT_NONE_U8,
                tid: 0,
                tx_retries_limit: 7,
                tx_ctx: 0,
            })
            .is_ok();
        if ok {
            self.stats.eapol_tx = self.stats.eapol_tx.saturating_add(1);
        }
        ok
    }

    fn authorize_client<B: MacBackendIo>(
        &mut self,
        idx: usize,
        now_us: i64,
        io: &mut B,
        rates: &mut PeerRateTable,
        ba: &mut BaSessionTable,
    ) {
        let mac = self.clients[idx].mac;
        let aid = self.clients[idx].aid as u8;
        let rate_caps = self.clients[idx].rate_caps;
        let rssi = self.clients[idx].last_rssi;
        self.clients[idx].state = ApClientState::Authorized;

        let local_ht40 = self.cfg.ht_enabled && self.cfg.bandwidth != ChannelBandwidth::Bw20;
        rates.upsert_peer(&mac, rate_caps, rssi, local_ht40, now_us);

        let ev = WifiEventApStaConnected {
            mac,
            aid,
            is_mesh_child: false,
        };
        io.post_wifi_event(WIFI_EVENT_AP_STACONNECTED, struct_as_bytes(&ev));

        if self.cfg.ht_enabled && self.cfg.ampdu_enabled && rate_caps.ht_capable {
            if let Some(req) = ba.initiate_addba(mac, 0, self.cfg.ba_win_size, 0, now_us) {
                let seq = self.clients[idx].next_mgmt_seq();
                let act = BlockAckAction::AddbaReq {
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
                if let Ok(len) = {
                    let mut w = BufWriter::new(&mut plain);
                    act.build(&mut w, mac, self.cfg.own_mac, self.cfg.own_mac, seq)
                        .map(|()| w.len())
                } {
                    if self.send_mgmt_to_client(idx, &plain[..len], io) {
                        self.stats.addba_tx = self.stats.addba_tx.saturating_add(1);
                    }
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_auth<B: MacBackendIo>(
        &mut self,
        hdr: &MacHeader,
        body: &[u8],
        rx_ctrl: &RxFrameMeta,
        now_us: i64,
        io: &mut B,
        rates: &mut PeerRateTable,
        ba: &mut BaSessionTable,
        ampdu_tx: &mut TxAmpduCollector,
    ) {
        self.stats.auth_rx = self.stats.auth_rx.saturating_add(1);
        let Ok(auth) = AuthFrame::parse_body(body) else {
            return;
        };
        let AuthFrame::Open { auth_seq: 1, .. } = auth else {
            let seq = self.next_mgmt_seq();
            let mut buf = [0u8; 64];
            if let Ok(len) = {
                let mut w = BufWriter::new(&mut buf);
                AuthFrame::Open {
                    auth_seq: 2,
                    status_code: STATUS_UNSUPPORTED_AUTH_ALG,
                }
                .build(&mut w, hdr.addr2, self.cfg.own_mac, self.cfg.own_mac, seq)
                .map(|()| w.len())
            } {
                let _ = io.tx_80211(TxFrameRequest {
                    payload: &buf[..len],
                    rate: mgmt_rate().phy_rate,
                    flags: sys::RS_TX_FLAG_NONE as u8,
                    crypto_key_slot: RS_CRYPTO_KEY_SLOT_NONE_U8,
                    tid: 0,
                    tx_retries_limit: 7,
                    tx_ctx: 0,
                });
            }
            return;
        };

        let was_existing = self.find_client_idx(&hdr.addr2).is_some();
        let Some(idx) = self.find_or_alloc_client(&hdr.addr2) else {
            let seq = self.next_mgmt_seq();
            let mut buf = [0u8; 64];
            if let Ok(len) = {
                let mut w = BufWriter::new(&mut buf);
                AuthFrame::Open {
                    auth_seq: 2,
                    status_code: STATUS_AP_TOO_MANY_STAS,
                }
                .build(&mut w, hdr.addr2, self.cfg.own_mac, self.cfg.own_mac, seq)
                .map(|()| w.len())
            } {
                let _ = io.tx_80211(TxFrameRequest {
                    payload: &buf[..len],
                    rate: mgmt_rate().phy_rate,
                    flags: sys::RS_TX_FLAG_NONE as u8,
                    crypto_key_slot: RS_CRYPTO_KEY_SLOT_NONE_U8,
                    tid: 0,
                    tx_retries_limit: 7,
                    tx_ctx: 0,
                });
            }
            return;
        };

        if was_existing {
            // Tear down stale BA, A-MPDU, rate, PS pool, and HW RX BA state on re-authentication.
            ba.remove_peer(&hdr.addr2);
            ampdu_tx.remove_peer(&hdr.addr2);
            rates.remove_peer(&hdr.addr2);
            self.ps_free_client(idx);
            for tid in 0..8u8 {
                io.hw_ba_rx_teardown(&hdr.addr2, tid);
            }
        }

        self.clients[idx].state = ApClientState::Authenticated;
        self.clients[idx].ps_mode = false;
        self.clients[idx].last_ps_enter_us = 0;
        self.clients[idx].last_seen_us = now_us;
        self.clients[idx].last_rssi = rx_ctrl.rssi;
        self.clients[idx].rsna = None;
        self.clients[idx].ptk = None;
        self.clients[idx].tx_pn = 0;
        self.clients[idx].mgmt_tx_pn = 0;
        self.clients[idx].rx_replay = [ReplayWindow::new(); 16];
        self.clients[idx].mgmt_rx_replay.reset();
        if let Some(slot) = self.clients[idx].hw_key_slot.take() {
            io.hw_crypto_clear_key(slot);
        }

        let seq = self.clients[idx].next_mgmt_seq();
        let mut buf = [0u8; 64];
        if let Ok(len) = {
            let mut w = BufWriter::new(&mut buf);
            AuthFrame::Open {
                auth_seq: 2,
                status_code: STATUS_SUCCESS,
            }
            .build(&mut w, hdr.addr2, self.cfg.own_mac, self.cfg.own_mac, seq)
            .map(|()| w.len())
        } {
            let _ = io.tx_80211(TxFrameRequest {
                payload: &buf[..len],
                rate: mgmt_rate().phy_rate,
                flags: sys::RS_TX_FLAG_NONE as u8,
                crypto_key_slot: RS_CRYPTO_KEY_SLOT_NONE_U8,
                tid: 0,
                tx_retries_limit: 7,
                tx_ctx: 0,
            });
        }
    }

    fn send_assoc_resp<B: MacBackendIo>(&mut self, sta_mac: MacAddr, is_reassoc: bool, status_code: u16, aid: u16, seq: u16, io: &mut B) {
        let mut supp = SuppRatesIe::default();
        supp.len = SUPP_RATES_B.len() as u8;
        supp.rates[..SUPP_RATES_B.len()].copy_from_slice(&SUPP_RATES_B);
        let mut ext = ExtRatesIe::default();
        ext.len = EXT_RATES_G.len() as u8;
        ext.rates[..EXT_RATES_G.len()].copy_from_slice(&EXT_RATES_G);

        let (ht_cap, ht_op) = if status_code == STATUS_SUCCESS && self.cfg.ht_enabled {
            let (hc, sec, bw40) = match self.cfg.bandwidth {
                ChannelBandwidth::Bw40Above if self.cfg.channel <= 9 => {
                    (HtCapIe::esp32_ht40(), SecondaryChanOffset::Above, true)
                }
                ChannelBandwidth::Bw40Below if self.cfg.channel >= 5 => {
                    (HtCapIe::esp32_ht40(), SecondaryChanOffset::Below, true)
                }
                _ => (HtCapIe::esp32_ht20(), SecondaryChanOffset::None, false),
            };
            (Some(hc), Some(HtOpIe::new(self.cfg.channel, sec, bw40)))
        } else {
            (None, None)
        };

        let mut cap = CAP_ESS | CAP_SHORT_SLOT_TIME | CAP_SHORT_PREAMBLE;
        if self.cfg.auth_mode != AuthMode::Open {
            cap |= CAP_PRIVACY;
        }

        let resp = AssocRespFrame {
            is_reassoc,
            capability: cap,
            status_code,
            aid,
            supp_rates: Some(supp),
            ext_rates: Some(ext),
            ht_cap,
            ht_op,
        };
        let mut buf = [0u8; 256];
        if let Ok(len) = {
            let mut w = BufWriter::new(&mut buf);
            resp.build_with_wmm(
                &mut w,
                sta_mac,
                self.cfg.own_mac,
                self.cfg.own_mac,
                seq,
                status_code == STATUS_SUCCESS,
            )
            .map(|()| w.len())
        } {
            let _ = io.tx_80211(TxFrameRequest {
                payload: &buf[..len],
                rate: mgmt_rate().phy_rate,
                flags: sys::RS_TX_FLAG_NONE as u8,
                crypto_key_slot: RS_CRYPTO_KEY_SLOT_NONE_U8,
                tid: 0,
                tx_retries_limit: 7,
                tx_ctx: 0,
            });
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_assoc_req<B: MacBackendIo>(
        &mut self,
        hdr: &MacHeader,
        is_reassoc: bool,
        body: &[u8],
        rx_ctrl: &RxFrameMeta,
        now_us: i64,
        io: &mut B,
        rates: &mut PeerRateTable,
        ba: &mut BaSessionTable,
        ampdu_tx: &mut TxAmpduCollector,
    ) {
        self.stats.assoc_rx = self.stats.assoc_rx.saturating_add(1);
        let Some(idx) = self.find_client_idx(&hdr.addr2) else {
            let seq = self.next_mgmt_seq();
            self.send_deauth_raw(hdr.addr2, seq, REASON_CLASS2_FRAME_FROM_NONAUTH, io);
            return;
        };
        if self.clients[idx].state == ApClientState::Idle {
            let seq = self.next_mgmt_seq();
            self.send_deauth_raw(hdr.addr2, seq, REASON_CLASS2_FRAME_FROM_NONAUTH, io);
            return;
        }

        let Ok(req) = AssocReqFrame::parse_body(body, is_reassoc) else {
            return;
        };
        if let Some(ref ssid) = req.ssid {
            if ssid.len as usize != self.cfg.ssid_len
                || ssid.as_bytes() != &self.cfg.ssid[..self.cfg.ssid_len]
            {
                let seq = self.clients[idx].next_mgmt_seq();
                self.send_assoc_resp(hdr.addr2, is_reassoc, STATUS_UNSPECIFIED_FAILURE, 0, seq, io);
                return;
            }
        }

        let peer_pmf = if self.cfg.auth_mode != AuthMode::Open {
            let Some(ref rsn) = req.rsn else {
                let seq = self.clients[idx].next_mgmt_seq();
                self.send_assoc_resp(hdr.addr2, is_reassoc, REASON_INVALID_IE, 0, seq, io);
                return;
            };
            if !rsn.contains_akm(AKM_PSK) || !rsn.contains_pairwise(CIPHER_CCMP_128) {
                let seq = self.clients[idx].next_mgmt_seq();
                self.send_assoc_resp(hdr.addr2, is_reassoc, STATUS_INVALID_AKMP, 0, seq, io);
                return;
            }
            rsn.mfpc()
        } else {
            false
        };

        if self.clients[idx].state == ApClientState::Authorized {
            ba.remove_peer(&hdr.addr2);
            ampdu_tx.remove_peer(&hdr.addr2);
            self.ps_free_client(idx);
            self.clients[idx].ps_mode = false;
            for tid in 0..8u8 {
                io.hw_ba_rx_teardown(&hdr.addr2, tid);
            }
        }
        self.clients[idx].last_seen_us = now_us;
        self.clients[idx].last_rssi = rx_ctrl.rssi;
        self.clients[idx].rate_caps = extract_ht_rate_caps(req.ht_cap.as_ref(), None);
        self.clients[idx].pmf_active = peer_pmf;
        self.clients[idx].state = ApClientState::Associated;

        let aid = self.clients[idx].aid;
        let seq = self.clients[idx].next_mgmt_seq();
        self.send_assoc_resp(hdr.addr2, is_reassoc, STATUS_SUCCESS, aid, seq, io);

        if self.cfg.auth_mode == AuthMode::Open {
            self.authorize_client(idx, now_us, io, rates, ba);
        } else {
            let Some(ref pmk) = self.pmk else {
                return;
            };
            let igtk_opt = if peer_pmf { Some(self.igtk.clone()) } else { None };
            let Ok(mut rsna) = ApRsna::new(
                RsnaAkm::Wpa2Psk,
                self.cfg.own_mac,
                hdr.addr2,
                pmk.clone(),
                &self.rsn_ie_raw[..self.rsn_ie_len],
                self.gtk.clone(),
                igtk_opt,
            ) else {
                return;
            };
            let mut rng = |out: &mut [u8]| -> Result<(), CryptoError> {
                io.fill_random(out).or_else(|_| fill_random(out))
            };
            if let Ok(m1) = rsna.start_4way(&mut rng) {
                self.clients[idx].rsna = Some(rsna);
                self.clients[idx].handshake_last_tx_us = now_us;
                self.clients[idx].handshake_retries = 0;
                self.send_eapol_to_client(idx, m1.as_slice(), io);
            }
        }
    }

    fn handle_eapol_from_client<B: MacBackendIo>(
        &mut self,
        idx: usize,
        eapol: &[u8],
        now_us: i64,
        io: &mut B,
        rates: &mut PeerRateTable,
        ba: &mut BaSessionTable,
        ampdu_tx: &mut TxAmpduCollector,
    ) {
        self.stats.eapol_rx = self.stats.eapol_rx.saturating_add(1);
        let Some(ref mut rsna) = self.clients[idx].rsna else {
            return;
        };
        match rsna.on_rx_eapol(eapol) {
            Ok(ApRsnaOutput::SendM3 { frame }) => {
                self.clients[idx].handshake_last_tx_us = now_us;
                self.clients[idx].handshake_retries = 0;
                self.send_eapol_to_client(idx, frame.as_slice(), io);
            }
            Ok(ApRsnaOutput::Established { ptk }) => {
                let mac = self.clients[idx].mac;
                if self.cfg.hw_crypto_enabled {
                    let slot = self.cfg.hw_crypto_slot_base.saturating_add(idx as u8);
                    if slot < 16
                        && io.hw_crypto_set_key(slot, &mac, KeyCipher::Ccmp128, ptk.tk.as_bytes(), true)
                    {
                        self.clients[idx].hw_key_slot = Some(slot);
                    }
                }
                self.clients[idx].ptk = Some(ptk);
                self.clients[idx].tx_pn = 0;
                self.clients[idx].rx_replay = [ReplayWindow::new(); 16];
                self.authorize_client(idx, now_us, io, rates, ba);
            }
            Err(RsnaError::MicMismatch) => {
                self.stats.wrong_password_events =
                    self.stats.wrong_password_events.saturating_add(1);
                let ev = WifiEventApWrongPassword {
                    mac: self.clients[idx].mac,
                };
                io.post_wifi_event(WIFI_EVENT_AP_WRONG_PASSWORD, struct_as_bytes(&ev));
                self.remove_client_idx(
                    idx,
                    REASON_MIC_FAILURE,
                    true,
                    now_us,
                    io,
                    rates,
                    ba,
                    ampdu_tx,
                );
            }
            Err(_) => {}
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn send_unicast_to_client<B: MacBackendIo>(
        &mut self,
        idx: usize,
        da: MacAddr,
        sa: MacAddr,
        ethertype: u16,
        payload: &[u8],
        now_us: i64,
        io: &mut B,
        rates: &mut PeerRateTable,
        ba: &mut BaSessionTable,
        ampdu_tx: &mut TxAmpduCollector,
    ) -> bool {
        if !self.clients[idx].in_use
            || self.clients[idx].state != ApClientState::Authorized
            || payload.len() > AP_MAX_PAYLOAD_LEN
        {
            return false;
        }
        if self.clients[idx].ps_mode {
            return self.ps_enqueue(idx, da, sa, ethertype, payload, now_us);
        }
        // Preserve strict FIFO TCP segment order when an awake client still has
        // buffered frames draining from `ps_pool`: append at the tail first, then drain.
        if self.ps_has_queued_for_client(idx) {
            if !self.ps_enqueue(idx, da, sa, ethertype, payload, now_us) {
                return false;
            }
            self.ps_drain_all_for_client(idx, now_us, io, rates, ba, ampdu_tx);
            return true;
        }
        match self.transmit_unicast_to_client(
            idx,
            da,
            sa,
            ethertype,
            payload,
            false,
            now_us,
            io,
            rates,
            ba,
            ampdu_tx,
        ) {
            UnicastEmitOutcome::Sent => true,
            UnicastEmitOutcome::AmpduBackpressured => {
                // `TxAmpduCollector` is temporarily full (`32/32` slots or `4/4` queues)
                // before any `BA seq` or `CCMP PN` was consumed: spill the unencrypted MSDU
                // into `ps_pool` (64 PSRAM slots -> 32 + 64 = 96-frame FIFO burst buffer)
                // so multi-stream TCP bursts never suffer silent tail-drops and drain 100%
                // in order as 8-subframe hardware A-MPDUs once HW TX slots free up.
                self.ps_enqueue(idx, da, sa, ethertype, payload, now_us)
            }
            UnicastEmitOutcome::Failed => false,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn transmit_ps_slot_to_client<B: MacBackendIo>(
        &mut self,
        idx: usize,
        slot_idx: usize,
        more_data: bool,
        now_us: i64,
        io: &mut B,
        rates: &mut PeerRateTable,
        ba: &mut BaSessionTable,
        ampdu_tx: &mut TxAmpduCollector,
    ) -> bool {
        let da = self.ps_pool[slot_idx].da;
        let sa = self.ps_pool[slot_idx].sa;
        let ethertype = self.ps_pool[slot_idx].ethertype;
        let plen = (self.ps_pool[slot_idx].len as usize).min(AP_MAX_PAYLOAD_LEN);
        let mut plain_body = [0u8; 8 + AP_MAX_PAYLOAD_LEN];
        let plain_len = {
            let mut pw = BufWriter::new(&mut plain_body);
            if (LlcSnap { ethertype }).write(&mut pw).is_err()
                || pw.write_bytes(&self.ps_pool[slot_idx].data[..plen]).is_err()
            {
                return false;
            }
            pw.len()
        };
        matches!(
            self.emit_unicast_llc_body_to_client(
                idx,
                da,
                sa,
                &plain_body[..plain_len],
                more_data,
                now_us,
                io,
                rates,
                ba,
                ampdu_tx,
            ),
            UnicastEmitOutcome::Sent
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn transmit_unicast_to_client<B: MacBackendIo>(
        &mut self,
        idx: usize,
        da: MacAddr,
        sa: MacAddr,
        ethertype: u16,
        payload: &[u8],
        more_data: bool,
        now_us: i64,
        io: &mut B,
        rates: &mut PeerRateTable,
        ba: &mut BaSessionTable,
        ampdu_tx: &mut TxAmpduCollector,
    ) -> UnicastEmitOutcome {
        if !self.clients[idx].in_use
            || self.clients[idx].state != ApClientState::Authorized
            || payload.len() > AP_MAX_PAYLOAD_LEN
        {
            return UnicastEmitOutcome::Failed;
        }
        let mut plain_body = [0u8; 8 + AP_MAX_PAYLOAD_LEN];
        let plain_len = {
            let mut pw = BufWriter::new(&mut plain_body);
            if (LlcSnap { ethertype }).write(&mut pw).is_err() || pw.write_bytes(payload).is_err() {
                return UnicastEmitOutcome::Failed;
            }
            pw.len()
        };
        self.emit_unicast_llc_body_to_client(
            idx,
            da,
            sa,
            &plain_body[..plain_len],
            more_data,
            now_us,
            io,
            rates,
            ba,
            ampdu_tx,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn emit_unicast_llc_body_to_client<B: MacBackendIo>(
        &mut self,
        idx: usize,
        da: MacAddr,
        sa: MacAddr,
        plain_body: &[u8],
        more_data: bool,
        now_us: i64,
        io: &mut B,
        rates: &mut PeerRateTable,
        ba: &mut BaSessionTable,
        ampdu_tx: &mut TxAmpduCollector,
    ) -> UnicastEmitOutcome {
        if !self.clients[idx].in_use
            || self.clients[idx].state != ApClientState::Authorized
            || plain_body.len() > 8 + AP_MAX_PAYLOAD_LEN
        {
            return UnicastEmitOutcome::Failed;
        }
        let plain_len = plain_body.len();
        let sta_mac = self.clients[idx].mac;
        let tid: u8 = 0;

        if self.cfg.auth_mode != AuthMode::Open
            && self.clients[idx].hw_key_slot.is_none()
            && self.clients[idx].ptk.is_none()
        {
            return UnicastEmitOutcome::Failed;
        }

        // Reuse the open tail batch's PHY rate while packing subframes 1..7 so
        // Minstrel samples 1:1 per hardware A-MPDU rather than splitting 8-subframe
        // batches with mid-batch 1-packet rate probes.
        let (phy_rate, ht40) = if let Some((open_rate, open_flags)) =
            ampdu_tx.open_tail_rate_and_flags(ba, &sta_mac, tid)
        {
            (open_rate, (open_flags & (sys::RS_TX_FLAG_HT40 as u8)) != 0)
        } else {
            let rd = rates.select_rate(&sta_mac, now_us);
            (rd.phy_rate, rd.ht40)
        };
        let mut flags = sys::RS_TX_FLAG_REPORT_STATUS as u8;
        if ht40 {
            flags |= sys::RS_TX_FLAG_HT40 as u8;
        }
        let (prep_flags, prep_key_slot, mpdu_len) = if self.cfg.auth_mode == AuthMode::Open {
            (flags, RS_CRYPTO_KEY_SLOT_NONE_U8, 26 + plain_len)
        } else if let Some(slot) = self.clients[idx].hw_key_slot {
            (
                flags | (sys::RS_TX_FLAG_HW_ENCRYPT as u8),
                slot,
                42 + plain_len,
            )
        } else {
            (flags, RS_CRYPTO_KEY_SLOT_NONE_U8, 42 + plain_len)
        };

        // Verify `TxAmpduCollector` headroom before consuming `BA seq` or `CCMP PN`
        // so backpressure (including during `ps_drain_all_for_client`) never creates
        // sequence/PN holes in the peer's RX reorder or replay windows.
        if !ampdu_tx.prepare_for_submit(
            ba,
            io,
            &sta_mac,
            tid,
            true,
            mpdu_len,
            phy_rate,
            prep_flags,
            prep_key_slot,
            now_us,
        ) {
            return UnicastEmitOutcome::AmpduBackpressured;
        }

        let seq_num = ba.assign_tx_seq_at(&sta_mac, tid, now_us);
        let mut hdr = MacHeader::data_3addr(
            Some(tid),
            false,
            true,
            da,
            self.cfg.own_mac,
            sa,
            seq_num,
        );
        hdr.more_data = more_data;
        hdr.protected_frame = self.cfg.auth_mode != AuthMode::Open;

        let mut hdr_buf = [0u8; 32];
        let hdr_len = {
            let mut hw = BufWriter::new(&mut hdr_buf);
            if hdr.write(&mut hw).is_err() {
                return UnicastEmitOutcome::Failed;
            }
            hw.len()
        };

        let ok = if self.cfg.auth_mode == AuthMode::Open {
            let mut frame = [0u8; 32 + 8 + AP_MAX_PAYLOAD_LEN];
            frame[..hdr_len].copy_from_slice(&hdr_buf[..hdr_len]);
            frame[hdr_len..hdr_len + plain_len].copy_from_slice(plain_body);
            let req = TxFrameRequest {
                payload: &frame[..hdr_len + plain_len],
                rate: phy_rate,
                flags,
                crypto_key_slot: RS_CRYPTO_KEY_SLOT_NONE_U8,
                tid,
                tx_retries_limit: AP_UNICAST_DATA_TX_RETRIES,
                tx_ctx: 0,
            };
            ampdu_tx
                .submit_frame(ba, io, sta_mac, tid, true, req, now_us)
                .is_ok()
        } else if let Some(slot) = self.clients[idx].hw_key_slot {
            let Some(pn) = next_ccmp_pn(&mut self.clients[idx].tx_pn) else {
                return UnicastEmitOutcome::Failed;
            };
            let mut hw_frame = [0u8; 32 + 8 + 8 + AP_MAX_PAYLOAD_LEN + 8];
            let Ok(hw_len) = write_hw_ccmp_tx_frame(&mut hw_frame, &hdr, pn, 0, plain_body) else {
                return UnicastEmitOutcome::Failed;
            };
            flags |= sys::RS_TX_FLAG_HW_ENCRYPT as u8;
            let req = TxFrameRequest {
                payload: &hw_frame[..hw_len],
                rate: phy_rate,
                flags,
                crypto_key_slot: slot,
                tid,
                tx_retries_limit: AP_UNICAST_DATA_TX_RETRIES,
                tx_ctx: 0,
            };
            ampdu_tx
                .submit_frame(ba, io, sta_mac, tid, true, req, now_us)
                .is_ok()
        } else {
            let Some(ref ptk) = self.clients[idx].ptk else {
                return UnicastEmitOutcome::Failed;
            };
            let tk = ptk.tk.clone();
            let Some(pn) = next_ccmp_pn(&mut self.clients[idx].tx_pn) else {
                return UnicastEmitOutcome::Failed;
            };
            let mut enc = [0u8; 32 + 8 + 8 + AP_MAX_PAYLOAD_LEN + 8];
            let Ok(enc_len) =
                ccmp_encrypt_frame(&tk, pn, 0, &hdr_buf[..hdr_len], plain_body, &mut enc)
            else {
                return UnicastEmitOutcome::Failed;
            };
            let req = TxFrameRequest {
                payload: &enc[..enc_len],
                rate: phy_rate,
                flags,
                crypto_key_slot: RS_CRYPTO_KEY_SLOT_NONE_U8,
                tid,
                tx_retries_limit: AP_UNICAST_DATA_TX_RETRIES,
                tx_ctx: 0,
            };
            ampdu_tx
                .submit_frame(ba, io, sta_mac, tid, true, req, now_us)
                .is_ok()
        };

        if ok {
            self.stats.tx_data = self.stats.tx_data.saturating_add(1);
            UnicastEmitOutcome::Sent
        } else {
            UnicastEmitOutcome::Failed
        }
    }

    fn send_broadcast_data<B: MacBackendIo>(
        &mut self,
        da: MacAddr,
        sa: MacAddr,
        ethertype: u16,
        payload: &[u8],
        io: &mut B,
    ) -> bool {
        if self.authorized_count() == 0 || payload.len() > AP_MAX_PAYLOAD_LEN {
            return false;
        }
        let seq_num = self.next_bcast_seq();
        let mut hdr = MacHeader::data_3addr(Some(0), false, true, da, self.cfg.own_mac, sa, seq_num);
        hdr.protected_frame = self.cfg.auth_mode != AuthMode::Open;

        let mut hdr_buf = [0u8; 32];
        let hdr_len = {
            let mut hw = BufWriter::new(&mut hdr_buf);
            if hdr.write(&mut hw).is_err() {
                return false;
            }
            hw.len()
        };
        let mut plain_body = [0u8; 8 + AP_MAX_PAYLOAD_LEN];
        let plain_len = {
            let mut pw = BufWriter::new(&mut plain_body);
            if (LlcSnap { ethertype }).write(&mut pw).is_err() || pw.write_bytes(payload).is_err() {
                return false;
            }
            pw.len()
        };

        let rate_dec = bcast_rate();
        let flags = sys::RS_TX_FLAG_NO_ACK as u8;

        let ok = if self.cfg.auth_mode == AuthMode::Open {
            let mut frame = [0u8; 32 + 8 + AP_MAX_PAYLOAD_LEN];
            frame[..hdr_len].copy_from_slice(&hdr_buf[..hdr_len]);
            frame[hdr_len..hdr_len + plain_len].copy_from_slice(&plain_body[..plain_len]);
            io.tx_80211(TxFrameRequest {
                payload: &frame[..hdr_len + plain_len],
                rate: rate_dec.phy_rate,
                flags,
                crypto_key_slot: RS_CRYPTO_KEY_SLOT_NONE_U8,
                tid: 0,
                tx_retries_limit: 1,
                tx_ctx: 0,
            })
            .is_ok()
        } else {
            let Some(pn) = next_ccmp_pn(&mut self.gtk_tx_pn) else {
                return false;
            };
            let mut enc = [0u8; 32 + 8 + 8 + AP_MAX_PAYLOAD_LEN + 8];
            let Ok(enc_len) = ccmp_encrypt_frame(
                &self.gtk.key,
                pn,
                self.gtk.key_id,
                &hdr_buf[..hdr_len],
                &plain_body[..plain_len],
                &mut enc,
            ) else {
                return false;
            };
            io.tx_80211(TxFrameRequest {
                payload: &enc[..enc_len],
                rate: rate_dec.phy_rate,
                flags,
                crypto_key_slot: RS_CRYPTO_KEY_SLOT_NONE_U8,
                tid: 0,
                tx_retries_limit: 1,
                tx_ctx: 0,
            })
            .is_ok()
        };

        if ok {
            self.stats.tx_data = self.stats.tx_data.saturating_add(1);
        }
        ok
    }

    #[allow(clippy::too_many_arguments)]
    fn forward_delivered_eth<B: MacBackendIo>(
        &mut self,
        src_idx: usize,
        da: MacAddr,
        sa: MacAddr,
        ethertype: u16,
        eth_frame: &[u8],
        now_us: i64,
        io: &mut B,
        rates: &mut PeerRateTable,
        ba: &mut BaSessionTable,
        ampdu_tx: &mut TxAmpduCollector,
    ) {
        let payload = &eth_frame[14..];
        self.stats.rx_data = self.stats.rx_data.saturating_add(1);

        if is_mcast_mac(&da) {
            // Deliver to local netif AND forward wirelessly to other associated clients.
            let _ = io.rx_to_netif(self.cfg.netif_iface, eth_frame);
            if self.authorized_count() > 1
                && self.send_broadcast_data(da, sa, ethertype, payload, io)
            {
                self.stats.intra_bss_fwd = self.stats.intra_bss_fwd.saturating_add(1);
            }
            return;
        }

        // Intra-BSS unicast forwarding when DA is another authorised client.
        if let Some(dst_idx) = self.find_client_idx(&da) {
            if dst_idx != src_idx && self.clients[dst_idx].state == ApClientState::Authorized {
                if self.send_unicast_to_client(
                    dst_idx, da, sa, ethertype, payload, now_us, io, rates, ba, ampdu_tx,
                ) {
                    self.stats.intra_bss_fwd = self.stats.intra_bss_fwd.saturating_add(1);
                }
                return;
            }
        }

        // Otherwise bridge up to esp_netif.
        let _ = io.rx_to_netif(self.cfg.netif_iface, eth_frame);
    }

    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    pub fn deliver_data_mpdu<B: MacBackendIo>(
        &mut self,
        frame: &[u8],
        hw_crypto_status: RxCryptoStatus,
        now_us: i64,
        io: &mut B,
        rates: &mut PeerRateTable,
        ba: &mut BaSessionTable,
        ampdu_tx: &mut TxAmpduCollector,
    ) {
        enum PlainSrc {
            Frame(usize, usize),
            Scratch(usize),
        }

        if hw_crypto_status == RxCryptoStatus::HwMicErr {
            self.stats.rx_decrypt_errors = self.stats.rx_decrypt_errors.saturating_add(1);
            self.stats.dec_err_hw_mic = self.stats.dec_err_hw_mic.saturating_add(1);
            return;
        }
        let Ok((hdr, hdr_len)) = MacHeader::parse(frame) else {
            return;
        };
        if hdr.frame_type != crate::frame::FrameType::Data
            || (hdr.subtype != FC_STYPE_DATA && hdr.subtype != FC_STYPE_QOS_DATA)
            || !hdr.to_ds
            || hdr.from_ds
            || hdr.addr1 != self.cfg.own_mac
        {
            return;
        }
        self.stats.rx_mpdu_seen = self.stats.rx_mpdu_seen.saturating_add(1);
        let Some(idx) = self.find_client_idx(&hdr.addr2) else {
            let seq = self.next_mgmt_seq();
            self.send_deauth_raw(hdr.addr2, seq, REASON_CLASS3_FRAME_FROM_NONASSOC, io);
            return;
        };
        if !matches!(
            self.clients[idx].state,
            ApClientState::Associated | ApClientState::Authorized
        ) {
            return;
        }

        let is_amsdu = hdr.qos_ctrl.is_some_and(|q| (q & QOS_AMSDU_PRESENT) != 0);
        let tid = hdr.qos_ctrl.map_or(0, |q| (q & QOS_TID_MASK) as u8);
        let plain_src = if hdr.protected_frame {
            if self.clients[idx].state != ApClientState::Authorized {
                self.stats.rx_decrypt_errors = self.stats.rx_decrypt_errors.saturating_add(1);
                self.stats.dec_err_unauth = self.stats.dec_err_unauth.saturating_add(1);
                return;
            }
            if hw_crypto_status == RxCryptoStatus::HwOk {
                if frame.len() < hdr_len + 16 {
                    self.stats.rx_decrypt_errors = self.stats.rx_decrypt_errors.saturating_add(1);
                    self.stats.dec_err_short = self.stats.dec_err_short.saturating_add(1);
                    return;
                }
                let mut chdr = [0u8; 8];
                chdr.copy_from_slice(&frame[hdr_len..hdr_len + 8]);
                let Ok((pn, _)) = ccmp_parse_hdr(&chdr) else {
                    self.stats.rx_decrypt_errors = self.stats.rx_decrypt_errors.saturating_add(1);
                    self.stats.dec_err_short = self.stats.dec_err_short.saturating_add(1);
                    return;
                };
                if self.clients[idx].rx_replay[tid as usize].check(pn).is_err() {
                    // Duplicate retry or out-of-window replay: drop silently.
                    self.stats.dec_err_replay = self.stats.dec_err_replay.saturating_add(1);
                    return;
                }
                self.clients[idx].rx_replay[tid as usize].commit(pn);
                PlainSrc::Frame(hdr_len + 8, frame.len() - 8)
            } else {
                if frame.len() < hdr_len + 16 {
                    self.stats.rx_decrypt_errors = self.stats.rx_decrypt_errors.saturating_add(1);
                    self.stats.dec_err_short = self.stats.dec_err_short.saturating_add(1);
                    return;
                }
                let mut chdr = [0u8; 8];
                chdr.copy_from_slice(&frame[hdr_len..hdr_len + 8]);
                let Ok((hdr_pn, _)) = ccmp_parse_hdr(&chdr) else {
                    self.stats.rx_decrypt_errors = self.stats.rx_decrypt_errors.saturating_add(1);
                    self.stats.dec_err_short = self.stats.dec_err_short.saturating_add(1);
                    return;
                };
                if self.clients[idx].rx_replay[tid as usize].check(hdr_pn).is_err() {
                    // Duplicate retry or out-of-window replay: drop silently
                    // without decrypting or inflating rx_decrypt_errors.
                    self.stats.dec_err_replay = self.stats.dec_err_replay.saturating_add(1);
                    return;
                }
                let Some(tk) = self.clients[idx].ptk.as_ref().map(|p| p.tk.clone()) else {
                    self.stats.rx_decrypt_errors = self.stats.rx_decrypt_errors.saturating_add(1);
                    self.stats.dec_err_nokey = self.stats.dec_err_nokey.saturating_add(1);
                    return;
                };
                let Ok(info) = ccmp_decrypt_frame(&tk, None, frame, &mut self.rx_plain_buf) else {
                    self.stats.rx_decrypt_errors = self.stats.rx_decrypt_errors.saturating_add(1);
                    self.stats.dec_err_mic = self.stats.dec_err_mic.saturating_add(1);
                    // Bench debug: dump the trailing 8 bytes (CCMP MIC) and
                    // the payload head of the first few MIC failures. A zero
                    // MIC with a recognisable plaintext payload means the TX
                    // peer's hardware passed the frame through unencrypted
                    // (engine not armed); a non-zero MIC with random payload
                    // means it encrypted with non-matching key/nonce material.
                    if self.stats.dec_err_mic <= 3 && frame.len() >= hdr_len + 24 {
                        const HEX: &[u8; 16] = b"0123456789abcdef";
                        let mic_off = frame.len() - 8;
                        let head_off = hdr_len + 8;
                        let head_end = (head_off + 16).min(mic_off);
                        let mut buf = [0u8; 80];
                        let mut p = 0usize;
                        buf[p..p + 4].copy_from_slice(b"mic=");
                        p += 4;
                        for i in 0..8 {
                            buf[p] = HEX[(frame[mic_off + i] >> 4) as usize];
                            p += 1;
                            buf[p] = HEX[(frame[mic_off + i] & 0x0f) as usize];
                            p += 1;
                        }
                        buf[p] = b' ';
                        p += 1;
                        buf[p..p + 3].copy_from_slice(b"pl=");
                        p += 3;
                        for i in head_off..head_end {
                            buf[p] = HEX[(frame[i] >> 4) as usize];
                            p += 1;
                            buf[p] = HEX[(frame[i] & 0x0f) as usize];
                            p += 1;
                        }
                        if let Ok(msg) = core::str::from_utf8(&buf[..p]) {
                            io.log(2, "rust_mac", msg);
                        }
                    }
                    return;
                };
                // Commit PN only after AES-CCM MIC verification succeeds.
                self.clients[idx].rx_replay[tid as usize].commit(info.pn);
                PlainSrc::Scratch(info.plain_len)
            }
        } else {
            if self.cfg.auth_mode != AuthMode::Open {
                if is_amsdu {
                    self.stats.rx_decrypt_errors = self.stats.rx_decrypt_errors.saturating_add(1);
                    return;
                }
                let mut check = BufReader::new(&frame[hdr_len..]);
                match LlcSnap::parse(&mut check) {
                    Ok(llc) if llc.ethertype == ETHERTYPE_PAE => {}
                    _ => {
                        self.stats.rx_decrypt_errors =
                            self.stats.rx_decrypt_errors.saturating_add(1);
                        return;
                    }
                }
            }
            PlainSrc::Frame(hdr_len, frame.len())
        };

        self.clients[idx].last_seen_us = now_us;
        let mut eth = [0u8; 14 + AP_MAX_PAYLOAD_LEN];

        if !is_amsdu {
            let (ethertype, payload_len) = {
                let plain = match plain_src {
                    PlainSrc::Frame(s, e) => &frame[s..e],
                    PlainSrc::Scratch(len) => &self.rx_plain_buf[..len],
                };
                let mut pb = BufReader::new(plain);
                let Ok(llc) = LlcSnap::parse(&mut pb) else {
                    return;
                };
                let payload = pb.remaining_slice();
                if payload.len() > AP_MAX_PAYLOAD_LEN {
                    return;
                }
                eth[0..6].copy_from_slice(&hdr.addr3);
                eth[6..12].copy_from_slice(&hdr.addr2);
                eth[12..14].copy_from_slice(&llc.ethertype.to_be_bytes());
                eth[14..14 + payload.len()].copy_from_slice(payload);
                (llc.ethertype, payload.len())
            };

            if ethertype == ETHERTYPE_PAE && hdr.addr3 == self.cfg.own_mac {
                self.handle_eapol_from_client(
                    idx,
                    &eth[14..14 + payload_len],
                    now_us,
                    io,
                    rates,
                    ba,
                    ampdu_tx,
                );
                return;
            }
            if self.clients[idx].state != ApClientState::Authorized {
                return;
            }
            self.forward_delivered_eth(
                idx,
                hdr.addr3,
                hdr.addr2,
                ethertype,
                &eth[..14 + payload_len],
                now_us,
                io,
                rates,
                ba,
                ampdu_tx,
            );
            return;
        }

        // IEEE 802.11n A-MSDU unpacking (up to 3839 B across self.rx_plain_buf).
        if self.clients[idx].state != ApClientState::Authorized {
            return;
        }
        let plain_len = match plain_src {
            PlainSrc::Frame(s, e) => e.saturating_sub(s),
            PlainSrc::Scratch(len) => len,
        };
        let mut pos = 0usize;
        while pos + 14 <= plain_len {
            let (da, sa, ethertype, msdu_len, next_pos) = {
                let plain = match plain_src {
                    PlainSrc::Frame(s, e) => &frame[s..e],
                    PlainSrc::Scratch(len) => &self.rx_plain_buf[..len],
                };
                let mut da = ZERO_MAC;
                let mut sa = ZERO_MAC;
                da.copy_from_slice(&plain[pos..pos + 6]);
                sa.copy_from_slice(&plain[pos + 6..pos + 12]);
                // Mitigate CVE-2020-24588 (FragAttacks): reject forged A-MSDU whose
                // first/subsequent subframe DA spoofs the RFC 1042 SNAP header prefix.
                if da == FRAGATTACKS_RFC1042_DA {
                    return;
                }
                let sub_len = u16::from_be_bytes([plain[pos + 12], plain[pos + 13]]) as usize;
                let body_start = pos + 14;
                if sub_len > plain_len - body_start {
                    break;
                }
                let body_end = body_start + sub_len;
                let pad = (4 - ((14 + sub_len) & 3)) & 3;
                let next_pos = if body_end == plain_len {
                    plain_len
                } else {
                    (body_end + pad).min(plain_len)
                };

                if sa != hdr.addr2 || sub_len < 8 || (sub_len - 8) > AP_MAX_PAYLOAD_LEN {
                    pos = next_pos;
                    continue;
                }
                let mut sb = BufReader::new(&plain[body_start..body_end]);
                let Ok(llc) = LlcSnap::parse(&mut sb) else {
                    pos = next_pos;
                    continue;
                };
                if llc.ethertype == ETHERTYPE_PAE {
                    pos = next_pos;
                    continue;
                }
                let sub_payload = sb.remaining_slice();
                eth[0..6].copy_from_slice(&da);
                eth[6..12].copy_from_slice(&sa);
                eth[12..14].copy_from_slice(&llc.ethertype.to_be_bytes());
                eth[14..14 + sub_payload.len()].copy_from_slice(sub_payload);
                (da, sa, llc.ethertype, sub_payload.len(), next_pos)
            };
            self.forward_delivered_eth(
                idx,
                da,
                sa,
                ethertype,
                &eth[..14 + msdu_len],
                now_us,
                io,
                rates,
                ba,
                ampdu_tx,
            );
            pos = next_pos;
        }
    }

    fn handle_ba_action<B: MacBackendIo>(&mut self, hdr: &MacHeader, body: &[u8], now_us: i64, io: &mut B, ba: &mut BaSessionTable) {
        let Some(idx) = self.find_client_idx(&hdr.addr2) else {
            return;
        };
        if self.clients[idx].state != ApClientState::Authorized {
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
                    // client uses HT single-MPDU SIFS Auto-ACK without arming HW RX BA.
                    let seq = self.clients[idx].next_mgmt_seq();
                    let resp_act = BlockAckAction::AddbaResp {
                        dialog_token,
                        status_code: crate::ampdu::BA_STATUS_DECLINED,
                        ba_param_set: encode_ba_param_set(false, immediate_ba, tid, 0),
                        timeout: 0,
                    };
                    let mut plain = [0u8; 64];
                    if let Ok(len) = {
                        let mut w = BufWriter::new(&mut plain);
                        resp_act
                            .build(&mut w, hdr.addr2, self.cfg.own_mac, self.cfg.own_mac, seq)
                            .map(|()| w.len())
                    } {
                        let _ = self.send_mgmt_to_client(idx, &plain[..len], io);
                    }
                    return;
                }
                let ssn = decode_ssc(starting_seq_ctrl);
                let resp = ba.handle_addba_request(
                    hdr.addr2,
                    tid,
                    dialog_token,
                    ssn,
                    win_size,
                    timeout,
                    now_us,
                );
                if resp.should_setup_hw && self.cfg.ampdu_rx_hw {
                    let hw_ok = io.hw_ba_rx_setup_vif(
                        self.cfg.hw_filter_slot,
                        &hdr.addr2,
                        resp.tid,
                        ssn,
                        resp.win_size,
                    );
                    if !hw_ok {
                        // The software BA session is still established (the
                        // client was answered with SUCCESS), but the hardware
                        // RX BlockAck engine refused the session — A-MPDU
                        // subframes will not be reassembled for this peer.
                        self.stats.ba_hw_setup_fail =
                            self.stats.ba_hw_setup_fail.saturating_add(1);
                    }
                }
                // ampdu_rx_hw == false: the client still gets SUCCESS and
                // aggregates; subframes (if the radio delivers them without
                // RX AGG) flow through the software reorder path in
                // on_rx_frame_tagged (receive_mpdu + BAR-driven compressed BA).
                self.stats.addba_rx = self.stats.addba_rx.saturating_add(1);
                let seq = self.clients[idx].next_mgmt_seq();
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
                if let Ok(len) = {
                    let mut w = BufWriter::new(&mut plain);
                    resp_act
                        .build(&mut w, hdr.addr2, self.cfg.own_mac, self.cfg.own_mac, seq)
                        .map(|()| w.len())
                } {
                    let _ = self.send_mgmt_to_client(idx, &plain[..len], io);
                }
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
                let _ = ba.handle_addba_response(
                    &hdr.addr2,
                    tid,
                    dialog_token,
                    status_code,
                    win_size,
                    timeout,
                    now_us,
                );
            }
            BlockAckAction::Delba { delba_param_set, .. } => {
                let (is_initiator, tid) = decode_delba_param_set(delba_param_set);
                if ba.handle_delba_rx(&hdr.addr2, tid, is_initiator) && is_initiator {
                    io.hw_ba_rx_teardown(&hdr.addr2, tid);
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn on_rx_frame<B: MacBackendIo>(
        &mut self,
        frame: &[u8],
        rx_ctrl: &RxFrameMeta,
        hw_crypto_status: RxCryptoStatus,
        now_us: i64,
        io: &mut B,
        rates: &mut PeerRateTable,
        ba: &mut BaSessionTable,
        ampdu_tx: &mut TxAmpduCollector,
        scratch: &mut BaRxScratch,
    ) {
        self.on_rx_frame_tagged(
            frame,
            rx_ctrl,
            hw_crypto_status,
            now_us,
            io,
            rates,
            ba,
            ampdu_tx,
            scratch,
            0,
        );
    }

    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    pub fn on_rx_frame_tagged<B: MacBackendIo>(
        &mut self,
        frame: &[u8],
        rx_ctrl: &RxFrameMeta,
        hw_crypto_status: RxCryptoStatus,
        now_us: i64,
        io: &mut B,
        rates: &mut PeerRateTable,
        ba: &mut BaSessionTable,
        ampdu_tx: &mut TxAmpduCollector,
        scratch: &mut BaRxScratch,
        iface_tag: u8,
    ) {
        if !self.active || frame.len() < 16 {
            return;
        }
        let fc = u16::from_le_bytes([frame[0], frame[1]]);
        let ftype = ((fc >> 2) & 0x03) as u8;

        if ftype == FC_TYPE_CTRL {
            let Ok(ctrl) = ControlFrame::parse(frame) else {
                return;
            };
            match ctrl {
                ControlFrame::BlockAckReq { ra, ta, .. }
                    if ra == self.cfg.own_mac && self.find_client_idx(&ta).is_some() =>
                {
                    let tid = ctrl.tid();
                    let ssn = ctrl.starting_seq_num();
                    let mut out_cnt = 0usize;
                    let ba_res = ba.handle_bar(&ta, tid, ssn, now_us, |_seq, mpdu| {
                        if out_cnt < scratch.mpdus.len() && mpdu.len() <= MAX_AMPDU_FRAME_LEN {
                            scratch.mpdus[out_cnt].0[..mpdu.len()].copy_from_slice(mpdu);
                            scratch.mpdus[out_cnt].1 = mpdu.len() as u16;
                            out_cnt += 1;
                        }
                    });
                    for idx in 0..out_cnt {
                        let mlen = scratch.mpdus[idx].1 as usize;
                        if mlen > 1 {
                            let st = match scratch.mpdus[idx].0[0] & 0x03 {
                                1 => RxCryptoStatus::HwOk,
                                2 => RxCryptoStatus::HwKeyMiss,
                                _ => RxCryptoStatus::None,
                            };
                            self.deliver_data_mpdu(
                                &scratch.mpdus[idx].0[1..mlen],
                                st,
                                now_us,
                                io,
                                rates,
                                ba,
                                ampdu_tx,
                            );
                        }
                    }
                    if let Some((ba_params, delivered)) = ba_res {
                        self.stats.ba_rx_reordered =
                            self.stats.ba_rx_reordered.saturating_add(delivered as u32);
                        self.sync_peer_rx_hw_ba(&ta, io, ba);
                        let resp = ControlFrame::compressed_ba(
                            ta,
                            self.cfg.own_mac,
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
                                flags: sys::RS_TX_FLAG_NO_ACK as u8,
                                crypto_key_slot: RS_CRYPTO_KEY_SLOT_NONE_U8,
                                tid: 0,
                                tx_retries_limit: 1,
                                tx_ctx: 0,
                            });
                        }
                    }
                }
                ControlFrame::BlockAck { ra, ta, bitmap, .. }
                    if ra == self.cfg.own_mac && self.find_client_idx(&ta).is_some() =>
                {
                    let tid = ctrl.tid();
                    let ssn = ctrl.starting_seq_num();
                    let _ = ba.process_tx_ba_bitmap(
                        &ta,
                        tid,
                        ssn,
                        u64::from_le_bytes(bitmap),
                        now_us,
                    );
                }
                ControlFrame::PsPoll { bssid, ta, .. } if bssid == self.cfg.own_mac => {
                    if let Some(idx) = self.find_client_idx(&ta) {
                        self.clients[idx].last_seen_us = now_us;
                        self.clients[idx].last_rssi = rx_ctrl.rssi;
                        rates.update_rx_rssi(&ta, rx_ctrl.rssi, now_us);
                        if self.clients[idx].state == ApClientState::Authorized {
                            let ps_rem = self.ps_queued_count(idx);
                            if ampdu_tx
                                .pop_one_for_ps_poll(&ta, ps_rem, now_us, io)
                                .is_none()
                                && self.ps_pop_and_send_one(idx, now_us, io, rates, ba, ampdu_tx)
                            {
                                let ps_after = self.ps_queued_count(idx);
                                let _ = ampdu_tx.pop_one_for_ps_poll(&ta, ps_after, now_us, io);
                                self.drain_ready_pending_bars(ba, ampdu_tx, io);
                            }
                        }
                    }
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
                self.stats.rx_decrypt_errors = self.stats.rx_decrypt_errors.saturating_add(1);
                return;
            }
            if hdr.addr1 != self.cfg.own_mac || !hdr.to_ds || hdr.from_ds {
                return;
            }
            let mut is_authorized_client = false;
            if let Some(idx) = self.find_client_idx(&hdr.addr2) {
                self.clients[idx].last_rssi = rx_ctrl.rssi;
                self.clients[idx].last_seen_us = now_us;
                let new_ps = (frame[1] & 0x10) != 0;
                let was_ps = self.clients[idx].ps_mode;
                if new_ps {
                    self.clients[idx].last_ps_enter_us = now_us;
                }
                rates.update_rx_rssi(&hdr.addr2, rx_ctrl.rssi, now_us);
                if self.clients[idx].state == ApClientState::Authorized {
                    is_authorized_client = true;
                    if new_ps && !was_ps {
                        // Keep any staged `TxAmpduCollector` subframes parked intact
                        // rather than flushing them into `q_ap` single-MPDUs or dead air.
                        self.clients[idx].ps_mode = true;
                    } else if !new_ps
                        && (was_ps
                            || self.ps_queued_count(idx) > 0
                            || ampdu_tx.has_queued_for_peer(&hdr.addr2))
                    {
                        self.clients[idx].ps_mode = false;
                        self.ps_drain_all_for_client(idx, now_us, io, rates, ba, ampdu_tx);
                        if ampdu_tx.has_queued_for_peer(&hdr.addr2) {
                            let _ = ampdu_tx.flush_queue_no_retry(&hdr.addr2, 0, io);
                            self.drain_ready_pending_bars(ba, ampdu_tx, io);
                        }
                    } else {
                        self.clients[idx].ps_mode = new_ps;
                    }
                } else {
                    self.clients[idx].ps_mode = new_ps;
                }
            }

            if hdr.subtype == FC_STYPE_NULLFUNC {
                return;
            }
            if hdr.subtype == FC_STYPE_QOS_NULL {
                // Advance the RX Block Ack window past authorised QoS Null frames so
                // PM=1/PM=0 sequence increments never leave a phantom reorder gap.
                if is_authorized_client {
                    let tid = hdr.qos_ctrl.map_or(0, |q| (q & QOS_TID_MASK) as u8);
                    if ba.rx_state(&hdr.addr2, tid) == RxBaState::Established {
                        let mut out_cnt = 0usize;
                        let _ = ba.note_qos_null_seq(
                            &hdr.addr2,
                            tid,
                            hdr.seq_num,
                            now_us,
                            |_seq, mpdu| {
                                if out_cnt < scratch.mpdus.len() && mpdu.len() <= MAX_AMPDU_FRAME_LEN
                                {
                                    scratch.mpdus[out_cnt].0[..mpdu.len()].copy_from_slice(mpdu);
                                    scratch.mpdus[out_cnt].1 = mpdu.len() as u16;
                                    out_cnt += 1;
                                }
                            },
                        );
                        for idx in 0..out_cnt {
                            let mlen = scratch.mpdus[idx].1 as usize;
                            if mlen > 1 {
                                let st = match scratch.mpdus[idx].0[0] & 0x03 {
                                    1 => RxCryptoStatus::HwOk,
                                    2 => RxCryptoStatus::HwKeyMiss,
                                    _ => RxCryptoStatus::None,
                                };
                                self.deliver_data_mpdu(
                                    &scratch.mpdus[idx].0[1..mlen],
                                    st,
                                    now_us,
                                    io,
                                    rates,
                                    ba,
                                    ampdu_tx,
                                );
                                self.stats.ba_rx_reordered =
                                    self.stats.ba_rx_reordered.saturating_add(1);
                            }
                        }
                    }
                }
                return;
            }

            let tid = hdr.qos_ctrl.map_or(0, |q| (q & QOS_TID_MASK) as u8);
            if hdr.qos_ctrl.is_some()
                && ba.rx_state(&hdr.addr2, tid) == RxBaState::Established
                && 1 + frame.len() <= MAX_AMPDU_FRAME_LEN
            {
                let st_bits = match hw_crypto_status {
                    RxCryptoStatus::HwOk => 1u8,
                    RxCryptoStatus::HwKeyMiss => 2u8,
                    _ => 0u8,
                };
                scratch.tagged[0] = ((iface_tag & 0x0F) << 4) | st_bits;
                scratch.tagged[1..1 + frame.len()].copy_from_slice(frame);

                let mut out_cnt = 0usize;
                let _ = ba.receive_mpdu(
                    &hdr.addr2,
                    tid,
                    hdr.seq_num,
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
                for idx in 0..out_cnt {
                    let mlen = scratch.mpdus[idx].1 as usize;
                    if mlen > 1 {
                        let st = match scratch.mpdus[idx].0[0] & 0x03 {
                            1 => RxCryptoStatus::HwOk,
                            2 => RxCryptoStatus::HwKeyMiss,
                            _ => RxCryptoStatus::None,
                        };
                        self.deliver_data_mpdu(
                            &scratch.mpdus[idx].0[1..mlen],
                            st,
                            now_us,
                            io,
                            rates,
                            ba,
                            ampdu_tx,
                        );
                        self.stats.ba_rx_reordered = self.stats.ba_rx_reordered.saturating_add(1);
                    }
                }
            } else {
                self.deliver_data_mpdu(frame, hw_crypto_status, now_us, io, rates, ba, ampdu_tx);
            }
            return;
        }

        if ftype != FC_TYPE_MGMT || hdr.addr2 == self.cfg.own_mac {
            return;
        }

        match hdr.subtype {
            FC_STYPE_PROBE_REQ => {
                if hdr.addr1 != BROADCAST_MAC && hdr.addr1 != self.cfg.own_mac {
                    return;
                }
                let Ok(req) = ProbeReqFrame::parse_body(&frame[hdr_len..]) else {
                    return;
                };
                if let Some(ref ssid) = req.ssid {
                    if ssid.len != 0
                        && (ssid.len as usize != self.cfg.ssid_len
                            || ssid.as_bytes() != &self.cfg.ssid[..self.cfg.ssid_len])
                    {
                        return;
                    }
                }
                let _ = self.send_beacon_or_probe_resp(true, hdr.addr2, now_us, io, None);
            }
            FC_STYPE_AUTH if hdr.addr1 == self.cfg.own_mac => {
                self.handle_auth(
                    &hdr,
                    &frame[hdr_len..],
                    rx_ctrl,
                    now_us,
                    io,
                    rates,
                    ba,
                    ampdu_tx,
                );
            }
            FC_STYPE_ASSOC_REQ | FC_STYPE_REASSOC_REQ if hdr.addr1 == self.cfg.own_mac => {
                self.handle_assoc_req(
                    &hdr,
                    hdr.subtype == FC_STYPE_REASSOC_REQ,
                    &frame[hdr_len..],
                    rx_ctrl,
                    now_us,
                    io,
                    rates,
                    ba,
                    ampdu_tx,
                );
            }
            FC_STYPE_DEAUTH | FC_STYPE_DISASSOC if hdr.addr1 == self.cfg.own_mac => {
                if let Some(idx) = self.find_client_idx(&hdr.addr2) {
                    let mut dec_buf = [0u8; 64];
                    let body = if self.clients[idx].pmf_active
                        && self.clients[idx].state == ApClientState::Authorized
                    {
                        if !hdr.protected_frame {
                            self.stats.rx_decrypt_errors =
                                self.stats.rx_decrypt_errors.saturating_add(1);
                            return;
                        }
                        if hw_crypto_status == RxCryptoStatus::HwOk && frame.len() >= hdr_len + 16 {
                            &frame[hdr_len + 8..frame.len() - 8]
                        } else if let Some(ref ptk) = self.clients[idx].ptk {
                            let tk = ptk.tk.clone();
                            let Ok(info) = ccmp_decrypt_frame(
                                &tk,
                                Some(&mut self.clients[idx].mgmt_rx_replay),
                                frame,
                                &mut dec_buf,
                            ) else {
                                self.stats.rx_decrypt_errors =
                                    self.stats.rx_decrypt_errors.saturating_add(1);
                                return;
                            };
                            &dec_buf[..info.plain_len]
                        } else {
                            return;
                        }
                    } else {
                        &frame[hdr_len..]
                    };
                    let reason = DeauthFrame::parse_body(body)
                        .map_or(REASON_UNSPECIFIED, |d| d.reason_code);
                    {
                        const HEX: &[u8; 16] = b"0123456789abcdef";
                        let mut lbuf = [0u8; 64];
                        let prefix: &[u8] = if hdr.subtype == FC_STYPE_DEAUTH {
                            b"ap rx deauth mac="
                        } else {
                            b"ap rx disassoc mac="
                        };
                        lbuf[..prefix.len()].copy_from_slice(prefix);
                        let mut p = prefix.len();
                        for (bi, &b) in hdr.addr2.iter().enumerate() {
                            if bi > 0 {
                                lbuf[p] = b':';
                                p += 1;
                            }
                            lbuf[p] = HEX[(b >> 4) as usize];
                            lbuf[p + 1] = HEX[(b & 0x0f) as usize];
                            p += 2;
                        }
                        let rtag = b" reason=";
                        lbuf[p..p + rtag.len()].copy_from_slice(rtag);
                        p += rtag.len();
                        let mut r = reason;
                        let mut digits = [0u8; 5];
                        let mut dn = 0usize;
                        if r == 0 {
                            digits[0] = b'0';
                            dn = 1;
                        } else {
                            while r > 0 {
                                digits[dn] = b'0' + (r % 10) as u8;
                                dn += 1;
                                r /= 10;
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
                    self.remove_client_idx(idx, reason, false, now_us, io, rates, ba, ampdu_tx);
                }
            }
            FC_STYPE_ACTION if hdr.addr1 == self.cfg.own_mac => {
                let Some(idx) = self.find_client_idx(&hdr.addr2) else {
                    return;
                };
                let mut dec_buf = [0u8; 160];
                let body = if hdr.protected_frame {
                    if hw_crypto_status == RxCryptoStatus::HwOk && frame.len() >= hdr_len + 16 {
                        &frame[hdr_len + 8..frame.len() - 8]
                    } else if let Some(ref ptk) = self.clients[idx].ptk {
                        let tk = ptk.tk.clone();
                        let Ok(info) = ccmp_decrypt_frame(
                            &tk,
                            Some(&mut self.clients[idx].mgmt_rx_replay),
                            frame,
                            &mut dec_buf,
                        ) else {
                            self.stats.rx_decrypt_errors =
                                self.stats.rx_decrypt_errors.saturating_add(1);
                            return;
                        };
                        &dec_buf[..info.plain_len]
                    } else {
                        return;
                    }
                } else {
                    if self.clients[idx].pmf_active
                        && self.clients[idx].state == ApClientState::Authorized
                    {
                        self.stats.rx_decrypt_errors =
                            self.stats.rx_decrypt_errors.saturating_add(1);
                        return;
                    }
                    &frame[hdr_len..]
                };
                if !body.is_empty() && body[0] == ACTION_CAT_BLOCK_ACK {
                    self.handle_ba_action(&hdr, body, now_us, io, ba);
                }
            }
            _ => {}
        }
    }

    pub fn on_tx_ethernet<B: MacBackendIo>(
        &mut self,
        eth_frame: &[u8],
        now_us: i64,
        io: &mut B,
        rates: &mut PeerRateTable,
        ba: &mut BaSessionTable,
        ampdu_tx: &mut TxAmpduCollector,
    ) -> bool {
        if !self.active || eth_frame.len() < 14 {
            return false;
        }
        let payload = &eth_frame[14..];
        if payload.len() > AP_MAX_PAYLOAD_LEN {
            return false;
        }

        let mut da = ZERO_MAC;
        let mut sa = ZERO_MAC;
        da.copy_from_slice(&eth_frame[0..6]);
        sa.copy_from_slice(&eth_frame[6..12]);
        let ethertype = u16::from_be_bytes([eth_frame[12], eth_frame[13]]);

        if is_mcast_mac(&da) {
            return self.send_broadcast_data(da, sa, ethertype, payload, io);
        }

        let Some(idx) = self.find_client_idx(&da) else {
            return false;
        };
        self.send_unicast_to_client(idx, da, sa, ethertype, payload, now_us, io, rates, ba, ampdu_tx)
    }

    /// Emits pending Compressed BARs only for peers that are awake (`!ps_mode`)
    /// and have no queued data frames remaining in `io` (`q_ap`), re-queuing
    /// deferred `(peer, tid, ssn)` entries so slot-0 BARs never stall on sleeping
    /// clients or advance a peer's RX BA `WinStart` past queued MPDUs.
    pub(crate) fn drain_ready_pending_bars<B: MacBackendIo>(
        &self,
        ba: &BaSessionTable,
        ampdu_tx: &mut TxAmpduCollector,
        io: &mut B,
    ) {
        let mut deferred = [(ZERO_MAC, 0u8, None); crate::ampdu::TX_AMPDU_QUEUE_COUNT];
        let mut def_cnt = 0usize;
        while let Some((peer, bar_tid, ssn_opt)) = ampdu_tx.pop_pending_bar_with_ssn() {
            let sleeping = self
                .find_client_idx(&peer)
                .map_or(false, |idx| self.clients[idx].ps_mode);
            let has_queued = io.has_queued_tx_for_ra(&peer)
                || (ssn_opt.is_none() && ampdu_tx.queued_count(&peer, bar_tid) > 0);
            if sleeping || has_queued {
                if def_cnt < deferred.len() {
                    deferred[def_cnt] = (peer, bar_tid, ssn_opt);
                    def_cnt += 1;
                }
            } else {
                let _ = crate::ampdu::send_compressed_bar_at(
                    ba,
                    peer,
                    self.cfg.own_mac,
                    bar_tid,
                    ssn_opt,
                    io,
                );
            }
        }
        for &(peer, bar_tid, ssn_opt) in deferred.iter().take(def_cnt) {
            if let Some(ssn) = ssn_opt {
                ampdu_tx.record_pending_bar_at(peer, bar_tid, ssn);
            } else {
                ampdu_tx.record_pending_bar(peer, bar_tid);
            }
        }
    }

    pub(crate) fn stage_pending_ampdu_bars(
        &mut self,
        ba: &BaSessionTable,
        ampdu_tx: &mut TxAmpduCollector,
    ) {
        for idx in 0..MAX_AP_CLIENTS {
            if self.clients[idx].in_use
                && self.clients[idx].pending_ampdu_bar
                && !self.clients[idx].ps_mode
            {
                self.clients[idx].pending_ampdu_bar = false;
                ba.record_pending_bars_for_established_tx(&self.clients[idx].mac, ampdu_tx);
            }
        }
    }

    fn sync_peer_rx_hw_ba<B: MacBackendIo>(
        &self,
        peer: &MacAddr,
        io: &mut B,
        ba: &mut BaSessionTable,
    ) {
        if self.cfg.ampdu_rx_hw {
            let vif = self.cfg.hw_filter_slot;
            ba.drain_peer_rx_hw_resync(peer, |tid, new_ssn| {
                let _ = io.hw_ba_rx_setup_vif(
                    vif,
                    peer,
                    tid,
                    new_ssn,
                    HW_BA_RX_SCOREBOARD_WIN_SIZE,
                );
            });
        } else {
            ba.clear_peer_rx_hw_resync(peer);
        }
    }

    pub fn on_tx_status(&mut self, status: &TxOutcome, now_us: i64, rates: &mut PeerRateTable) {
        if !self.active {
            return;
        }
        if let Some(idx) = self.find_client_idx(&status.peer_mac) {
            if !status.acked && (status.flags & (sys::RS_TX_FLAG_AMPDU as u8)) != 0 {
                self.clients[idx].pending_ampdu_bar = true;
            }
            // Skip un-ACKed status updates while the client is dozing or within 30 ms
            // of entering PM=1 so frames already armed in HW TX slots right as the
            // station went to sleep never poison Minstrel rate selection.
            if !status.acked
                && (self.clients[idx].ps_mode
                    || (self.clients[idx].last_ps_enter_us != 0
                        && now_us.saturating_sub(self.clients[idx].last_ps_enter_us)
                            < PS_RACE_GUARD_US))
            {
                return;
            }
            let _ = rates.record_tx_outcome(status, now_us);
        }
    }

    pub fn tick<B: MacBackendIo>(
        &mut self,
        now_us: i64,
        io: &mut B,
        rates: &mut PeerRateTable,
        ba: &mut BaSessionTable,
        ampdu_tx: &mut TxAmpduCollector,
    ) {
        if !self.active {
            return;
        }

        self.stage_pending_ampdu_bars(ba, ampdu_tx);
        self.drain_ready_pending_bars(ba, ampdu_tx, io);

        for slot in &mut self.ps_pool {
            if slot.in_use && now_us.saturating_sub(slot.queued_us) > PS_QUEUE_EXPIRE_US {
                slot.in_use = false;
                slot.len = 0;
            }
        }

        if now_us >= self.next_beacon_us {
            io.notify_coex_tbtt();
            let _ = self.send_beacon_or_probe_resp(false, BROADCAST_MAC, now_us, io, Some(ampdu_tx));
            let interval_us = (self.cfg.beacon_interval_tu as i64).max(20) * 1024;
            self.next_beacon_us = now_us.saturating_add(interval_us);
        }

        for idx in 0..MAX_AP_CLIENTS {
            if !self.clients[idx].in_use {
                continue;
            }
            let client_mac = self.clients[idx].mac;
            self.sync_peer_rx_hw_ba(&client_mac, io, ba);
            if now_us.saturating_sub(self.clients[idx].last_seen_us) >= CLIENT_IDLE_TIMEOUT_US {
                self.remove_client_idx(
                    idx,
                    REASON_DISASSOC_INACTIVITY,
                    true,
                    now_us,
                    io,
                    rates,
                    ba,
                    ampdu_tx,
                );
                continue;
            }
            if self.clients[idx].state == ApClientState::Authorized
                && !self.clients[idx].ps_mode
                && self.ps_queued_count(idx) > 0
            {
                self.ps_drain_all_for_client(idx, now_us, io, rates, ba, ampdu_tx);
            }
            if self.clients[idx].state == ApClientState::Associated
                && self.cfg.auth_mode != AuthMode::Open
                && now_us.saturating_sub(self.clients[idx].handshake_last_tx_us) >= HANDSHAKE_RETRY_US
            {
                if self.clients[idx].handshake_retries >= HANDSHAKE_MAX_RETRIES {
                    self.remove_client_idx(
                        idx,
                        REASON_UNSPECIFIED,
                        true,
                        now_us,
                        io,
                        rates,
                        ba,
                        ampdu_tx,
                    );
                } else {
                    self.clients[idx].handshake_retries += 1;
                    self.clients[idx].handshake_last_tx_us = now_us;
                    let mut rng = |out: &mut [u8]| -> Result<(), CryptoError> {
                        io.fill_random(out).or_else(|_| fill_random(out))
                    };
                    if let Some(ref mut rsna) = self.clients[idx].rsna {
                        let eapol_res = match rsna.state {
                            ApRsnaState::SentM3 => rsna.retransmit_m3(),
                            _ => rsna.start_4way(&mut rng),
                        };
                        if let Ok(frame) = eapol_res {
                            self.send_eapol_to_client(idx, frame.as_slice(), io);
                        }
                    }
                }
            }
        }
    }
}

/// Standalone SoftAP node owning its own `PeerRateTable`, `BaSessionTable`, and `TxAmpduCollector`.
pub struct ApNode<IO: MacBackendIo> {
    pub core: ApCore<IO>,
    pub rates: PeerRateTable,
    pub ba: BaSessionTable,
    pub ampdu_tx: TxAmpduCollector,
    pub ba_scratch: BaRxScratch,
}

impl<IO: MacBackendIo> ApNode<IO> {
    pub const fn empty() -> Self {
        Self {
            core: ApCore::empty(),
            rates: PeerRateTable::new(),
            ba: BaSessionTable::new(),
            ampdu_tx: TxAmpduCollector::new(),
            ba_scratch: BaRxScratch::zeroed(),
        }
    }

    pub fn new(cfg: ApConfig) -> Self {
        let mut node = Self::empty();
        node.init(cfg, 0);
        node
    }

    pub fn init(&mut self, cfg: ApConfig, now_us: i64) {
        self.rates.clear();
        self.ba.clear();
        self.ampdu_tx.clear();
        self.core.init(cfg, now_us, &mut self.rates);
    }

    pub fn start(&mut self, now_us: i64, io: &mut IO) -> bool {
        self.core.start(now_us, io, true)
    }

    pub fn stop(&mut self, now_us: i64, io: &mut IO) {
        self.core
            .stop(now_us, io, &mut self.rates, &mut self.ba, &mut self.ampdu_tx);
    }

    pub fn deauth_sta(&mut self, mac: &MacAddr, reason: u16, now_us: i64, io: &mut IO) -> bool {
        self.core.deauth_sta(
            mac,
            reason,
            now_us,
            io,
            &mut self.rates,
            &mut self.ba,
            &mut self.ampdu_tx,
        )
    }

    pub fn on_rx_frame(
        &mut self,
        frame: &[u8],
        rx_ctrl: &RxFrameMeta,
        hw_crypto_status: RxCryptoStatus,
        now_us: i64,
        io: &mut IO,
    ) {
        self.core.on_rx_frame(
            frame,
            rx_ctrl,
            hw_crypto_status,
            now_us,
            io,
            &mut self.rates,
            &mut self.ba,
            &mut self.ampdu_tx,
            &mut self.ba_scratch,
        );
    }

    pub fn on_tx_ethernet(&mut self, eth_frame: &[u8], now_us: i64, io: &mut IO) -> bool {
        self.core.on_tx_ethernet(
            eth_frame,
            now_us,
            io,
            &mut self.rates,
            &mut self.ba,
            &mut self.ampdu_tx,
        )
    }

    pub fn on_tx_status(&mut self, status: &TxOutcome, now_us: i64) {
        self.core.on_tx_status(status, now_us, &mut self.rates);
        self.core
            .stage_pending_ampdu_bars(&self.ba, &mut self.ampdu_tx);
    }

    #[inline]
    pub fn has_awake_ps_pending(&self) -> bool {
        self.core.has_awake_ps_pending()
    }

    #[inline]
    pub fn is_ap_client_sleeping(&self, mac: &MacAddr) -> bool {
        self.core.is_ap_client_sleeping(mac)
    }

    pub fn tick(&mut self, now_us: i64, io: &mut IO) {
        let core_ref = &self.core;
        let _ = self.ampdu_tx.flush_expired_with(
            now_us,
            AMPDU_FLUSH_AGE_US,
            io,
            |peer| core_ref.is_ap_client_sleeping(peer),
        );
        self.core
            .drain_ready_pending_bars(&self.ba, &mut self.ampdu_tx, io);

        let mut out_cnt = 0usize;
        let mut expired = [(ZERO_MAC, 0u8); 8];
        let mut exp_cnt = 0usize;

        self.ba.ampdu_tick(
            now_us,
            |_peer, _tid, _seq, mpdu| {
                if out_cnt < self.ba_scratch.mpdus.len() && mpdu.len() <= MAX_AMPDU_FRAME_LEN {
                    self.ba_scratch.mpdus[out_cnt].0[..mpdu.len()].copy_from_slice(mpdu);
                    self.ba_scratch.mpdus[out_cnt].1 = mpdu.len() as u16;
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
            let mlen = self.ba_scratch.mpdus[idx].1 as usize;
            if mlen > 1 {
                let st = match self.ba_scratch.mpdus[idx].0[0] & 0x03 {
                    1 => RxCryptoStatus::HwOk,
                    2 => RxCryptoStatus::HwKeyMiss,
                    _ => RxCryptoStatus::None,
                };
                self.core.deliver_data_mpdu(
                    &self.ba_scratch.mpdus[idx].0[1..mlen],
                    st,
                    now_us,
                    io,
                    &mut self.rates,
                    &mut self.ba,
                    &mut self.ampdu_tx,
                );
                self.core.stats.ba_rx_reordered = self.core.stats.ba_rx_reordered.saturating_add(1);
            }
        }
        for &(peer_mac, tid) in expired.iter().take(exp_cnt) {
            io.hw_ba_rx_teardown(&peer_mac, tid);
        }

        self.core
            .tick(now_us, io, &mut self.rates, &mut self.ba, &mut self.ampdu_tx);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ampdu::TxBaState;
    use crate::rate::{PHY_RATE_MCS0_LGI, PHY_RATE_MCS7_SGI};
    use crate::sta::{StaConfig, StaNode, StaState};
    use crate::types::OperatingMode;

    #[derive(Clone)]
    struct SimTx {
        payload: std::vec::Vec<u8>,
        rate: u32,
        flags: u8,
        crypto_key_slot: u8,
        tx_retries_limit: u8,
    }

    struct SimIo {
        own_mac: MacAddr,
        tx_queue: std::vec::Vec<SimTx>,
        rx_eth: std::vec::Vec<std::vec::Vec<u8>>,
        events: std::vec::Vec<(i32, std::vec::Vec<u8>)>,
        hw_keys: [Option<(MacAddr, [u8; 16])>; 16],
        channel: u8,
        bw: ChannelBandwidth,
        iface_up: bool,
        seed: u64,
        allow_hw_crypto: bool,
        fail_tx_80211: bool,
        fail_tx_ampdu_batch: bool,
        queued_ra: Option<MacAddr>,
        ampdu_batches: u32,
        last_ba_rx_vif: Option<u8>,
        ba_rx_setups: std::vec::Vec<(u8, MacAddr, u8, u16, u8)>,
    }

    impl SimIo {
        fn new(own_mac: MacAddr, seed: u64) -> Self {
            Self {
                own_mac,
                tx_queue: std::vec::Vec::new(),
                rx_eth: std::vec::Vec::new(),
                events: std::vec::Vec::new(),
                hw_keys: [None; 16],
                channel: 1,
                bw: ChannelBandwidth::Bw20,
                iface_up: false,
                seed,
                allow_hw_crypto: true,
                fail_tx_80211: false,
                fail_tx_ampdu_batch: false,
                queued_ra: None,
                ampdu_batches: 0,
                last_ba_rx_vif: None,
                ba_rx_setups: std::vec::Vec::new(),
            }
        }
    }

    impl MacBackendIo for SimIo {
        fn now_us(&self) -> i64 { 0 }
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
            if self.fail_tx_80211 {
                return Err(());
            }
            self.tx_queue.push(SimTx {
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
            if self.fail_tx_ampdu_batch {
                return Err(());
            }
            self.ampdu_batches += 1;
            for req in requests {
                self.tx_queue.push(SimTx {
                    payload: req.payload.to_vec(),
                    rate,
                    flags,
                    crypto_key_slot,
                    tx_retries_limit: req.tx_retries_limit,
                });
            }
            Ok(())
        }
        fn has_queued_tx_for_ra(&self, ra: &MacAddr) -> bool {
            self.queued_ra.as_ref() == Some(ra)
        }
        fn rx_to_netif(&mut self, _: sys::rs_mac_interface_type_t, eth: &[u8]) -> Result<(), ()> {
            self.rx_eth.push(eth.to_vec());
            Ok(())
        }
        fn mark_iface_up(&mut self, _: sys::rs_mac_interface_type_t) { self.iface_up = true; }
        fn mark_iface_down(&mut self, _: sys::rs_mac_interface_type_t) { self.iface_up = false; }
        fn change_channel_ex(&mut self, ch: u8, bw: ChannelBandwidth) {
            self.channel = ch;
            self.bw = bw;
        }
        fn set_operating_mode(&mut self, _: OperatingMode) {}
        fn filters_set_scanning(&mut self, _: u8, _: &MacAddr) {}
        fn filters_set_client(&mut self, _: u8, _: &MacAddr, _: &MacAddr) {}
        fn filters_set_ap(&mut self, _: u8, _: &MacAddr) {}
        fn filters_set_mesh(&mut self, _: u8, _: &MacAddr) {}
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
        fn hw_ba_rx_setup(&mut self, _: &MacAddr, _: u8, _: u16, _: u8) -> bool { true }
        fn hw_ba_rx_setup_vif(
            &mut self,
            if_idx: u8,
            peer_mac: &MacAddr,
            tid: u8,
            ssn: u16,
            win_size: u8,
        ) -> bool {
            self.last_ba_rx_vif = Some(if_idx);
            self.ba_rx_setups
                .push((if_idx, *peer_mac, tid, ssn, win_size));
            true
        }
        fn hw_ba_rx_teardown(&mut self, _: &MacAddr, _: u8) {}
        fn get_iface_mac(&self, _: sys::rs_mac_interface_type_t) -> MacAddr { self.own_mac }
        fn post_wifi_event(&mut self, id: i32, data: &[u8]) {
            self.events.push((id, data.to_vec()));
        }
        fn notify_coex_tbtt(&mut self) {}
        fn log(&self, _: u8, _: &str, _: &str) {}
    }

    fn rx_meta(ch: u8) -> RxFrameMeta {
        RxFrameMeta {
            rssi: -42,
            rate: PHY_RATE_MCS0_LGI as u8,
            mcs: 4,
            sig_mode: 1,
            cwb: false,
            sgi: true,
            channel: ch,
            secondary_channel: 0,
            filter_match: 0,
            timestamp_us: 0,
            hw_crypto: RxCryptoStatus::None,
        }
    }

    /// Simulates HW CCMP-128 in-place encryption on TX / decryption on RX when `RS_TX_FLAG_HW_ENCRYPT` is set.
    fn sim_hw_transform(tx: &SimTx, dst_io: &SimIo) -> (std::vec::Vec<u8>, RxCryptoStatus) {
        if (tx.flags & (sys::RS_TX_FLAG_HW_ENCRYPT as u8)) == 0 {
            return (tx.payload.clone(), RxCryptoStatus::None);
        }
        // Check if destination has a matching HW key for TA; if so, simulate HW decrypt -> HwOk; else encrypt in SW -> HwKeyMiss.
        let (hdr, hlen) = MacHeader::parse(&tx.payload).unwrap();
        let src_key = [0u8; 16]; // Wait: caller uses real key from src_io
        let _ = (hdr, hlen, src_key, dst_io);
        (tx.payload.clone(), RxCryptoStatus::None)
    }

    fn deliver_air(
        src_io: &mut SimIo,
        ap: &mut ApNode<SimIo>,
        ap_io: &mut SimIo,
        stas: &mut [StaNode<SimIo>],
        sta_ios: &mut [SimIo],
        now_us: i64,
    ) {
        let mut from_ap: std::vec::Vec<SimTx> = ap_io.tx_queue.drain(..).collect();
        for tx in from_ap.drain(..) {
            let (frame, st) = if (tx.flags & (sys::RS_TX_FLAG_HW_ENCRYPT as u8)) != 0 {
                let (_, key) = ap_io.hw_keys[tx.crypto_key_slot as usize].unwrap();
                let (hdr, hlen) = MacHeader::parse(&tx.payload).unwrap();
                let mut chdr = [0u8; 8];
                chdr.copy_from_slice(&tx.payload[hlen..hlen + 8]);
                let (pn, kid) = ccmp_parse_hdr(&chdr).unwrap();
                let plain = &tx.payload[hlen + 8..tx.payload.len() - 8];
                let mut enc = [0u8; 1700];
                let elen = ccmp_encrypt_frame(&Key16::new(key), pn, kid, &tx.payload[..hlen], plain, &mut enc).unwrap();
                let _ = hdr;
                (enc[..elen].to_vec(), RxCryptoStatus::HwKeyMiss)
            } else {
                (tx.payload, RxCryptoStatus::None)
            };

            let meta = rx_meta(ap.core.cfg.channel);
            for (s, sio) in stas.iter_mut().zip(sta_ios.iter_mut()) {
                s.on_rx_frame(&frame, &meta, st, now_us, sio);
            }
        }

        let _ = src_io;
        for (i, sio) in sta_ios.iter_mut().enumerate() {
            let mut from_sta: std::vec::Vec<SimTx> = sio.tx_queue.drain(..).collect();
            for tx in from_sta.drain(..) {
                let (frame, st) = if (tx.flags & (sys::RS_TX_FLAG_HW_ENCRYPT as u8)) != 0 {
                    let (_, key) = sio.hw_keys[tx.crypto_key_slot as usize].unwrap();
                    let (_, hlen) = MacHeader::parse(&tx.payload).unwrap();
                    let mut chdr = [0u8; 8];
                    chdr.copy_from_slice(&tx.payload[hlen..hlen + 8]);
                    let (pn, kid) = ccmp_parse_hdr(&chdr).unwrap();
                    let plain = &tx.payload[hlen + 8..tx.payload.len() - 8];
                    let mut enc = [0u8; 1700];
                    let elen = ccmp_encrypt_frame(&Key16::new(key), pn, kid, &tx.payload[..hlen], plain, &mut enc).unwrap();
                    (enc[..elen].to_vec(), RxCryptoStatus::HwKeyMiss)
                } else {
                    (tx.payload, RxCryptoStatus::None)
                };
                let meta = rx_meta(stas[i].core.active_channel);
                ap.on_rx_frame(&frame, &meta, st, now_us, ap_io);
            }
        }
        let _ = sim_hw_transform;
    }

    fn make_eth(dst: MacAddr, src: MacAddr, payload: &[u8]) -> std::vec::Vec<u8> {
        let mut v = std::vec::Vec::with_capacity(14 + payload.len());
        v.extend_from_slice(&dst);
        v.extend_from_slice(&src);
        v.extend_from_slice(&0x0800u16.to_be_bytes());
        v.extend_from_slice(payload);
        v
    }

    #[test]
    fn open_ap_multi_sta_unique_aids_and_intra_bss_forwarding() {
        let ap_mac = [0x02, 0x10, 0x00, 0x00, 0x00, 0x01];
        let sta1_mac = [0x02, 0x20, 0x00, 0x00, 0x00, 0x01];
        let sta2_mac = [0x02, 0x20, 0x00, 0x00, 0x00, 0x02];
        let ssid = b"openmac-open-ap";

        let mut ap_cfg = ApConfig::default();
        ap_cfg.own_mac = ap_mac;
        ap_cfg.ssid[..ssid.len()].copy_from_slice(ssid);
        ap_cfg.ssid_len = ssid.len();
        ap_cfg.auth_mode = AuthMode::Open;
        ap_cfg.channel = 1;

        let mut ap = ApNode::new(ap_cfg);
        let mut ap_io = SimIo::new(ap_mac, 1);
        assert!(ap.start(1_000, &mut ap_io));
        assert!(ap_io.iface_up);

        let mut stas = [
            {
                let mut c = StaConfig::default();
                c.own_mac = sta1_mac;
                c.ssid[..ssid.len()].copy_from_slice(ssid);
                c.ssid_len = ssid.len();
                StaNode::new(c)
            },
            {
                let mut c = StaConfig::default();
                c.own_mac = sta2_mac;
                c.ssid[..ssid.len()].copy_from_slice(ssid);
                c.ssid_len = ssid.len();
                StaNode::new(c)
            },
        ];
        let mut sta_ios = [SimIo::new(sta1_mac, 2), SimIo::new(sta2_mac, 3)];
        stas[0].start(1_000, &mut sta_ios[0]);
        stas[1].start(1_000, &mut sta_ios[1]);

        // AP sends beacon -> both STAs record scan result and verify real TIM IE.
        ap.tick(2_000, &mut ap_io);
        let bcn_pkt = ap_io.tx_queue[0].payload.clone();
        let (_, bcn_hlen) = MacHeader::parse(&bcn_pkt).unwrap();
        let parsed_bcn = BeaconFrame::parse_body(&bcn_pkt[bcn_hlen..]).unwrap();
        assert_eq!(parsed_bcn.tim.unwrap().bitmap_len, 1);
        assert_eq!(parsed_bcn.tim.unwrap().partial_virtual_bitmap[0], 0);

        let mut dummy = SimIo::new(ZERO_MAC, 99);
        deliver_air(&mut dummy, &mut ap, &mut ap_io, &mut stas, &mut sta_ios, 3_000);
        assert!(stas[0].connect(4_000, &mut sta_ios[0]));
        assert!(stas[1].connect(4_000, &mut sta_ios[1]));

        let mut t = 5_000i64;
        for _ in 0..8 {
            t += 3_000;
            ap.tick(t, &mut ap_io);
            stas[0].tick(t, &mut sta_ios[0]);
            stas[1].tick(t, &mut sta_ios[1]);
            deliver_air(&mut dummy, &mut ap, &mut ap_io, &mut stas, &mut sta_ios, t + 500);
        }

        assert_eq!(stas[0].state(), StaState::Connected);
        assert_eq!(stas[1].state(), StaState::Connected);
        assert_eq!(ap.core.authorized_count(), 2);
        // Verify unique AIDs 1 and 2 (slot-overwrite regression check!).
        assert_ne!(stas[0].core.aid, stas[1].core.aid);
        assert_eq!(ap.core.find_client(&sta1_mac).unwrap().aid, 1);
        assert_eq!(ap.core.find_client(&sta2_mac).unwrap().aid, 2);

        // Intra-BSS unicast forwarding: STA1 -> AP -> STA2
        let intra = make_eth(sta2_mac, sta1_mac, b"sta1-to-sta2-intra-bss");
        assert!(stas[0].on_tx_ethernet(&intra, t + 100, &mut sta_ios[0]));
        for _ in 0..4 {
            t += 3_000;
            ap.tick(t, &mut ap_io);
            stas[0].tick(t, &mut sta_ios[0]);
            stas[1].tick(t, &mut sta_ios[1]);
            deliver_air(&mut dummy, &mut ap, &mut ap_io, &mut stas, &mut sta_ios, t + 500);
        }
        assert_eq!(ap.core.stats.intra_bss_fwd, 1);
        assert_eq!(sta_ios[1].rx_eth.len(), 1);
        assert_eq!(sta_ios[1].rx_eth[0], intra);

        // Intra-BSS broadcast forwarding: STA1 -> AP -> (netif + STA2)
        let bcast = make_eth(BROADCAST_MAC, sta1_mac, b"arp-bcast");
        ap_io.rx_eth.clear();
        sta_ios[1].rx_eth.clear();
        assert!(stas[0].on_tx_ethernet(&bcast, t + 100, &mut sta_ios[0]));
        for _ in 0..4 {
            t += 3_000;
            ap.tick(t, &mut ap_io);
            stas[0].tick(t, &mut sta_ios[0]);
            stas[1].tick(t, &mut sta_ios[1]);
            deliver_air(&mut dummy, &mut ap, &mut ap_io, &mut stas, &mut sta_ios, t + 500);
        }
        assert_eq!(ap_io.rx_eth.len(), 1);
        assert_eq!(sta_ios[1].rx_eth.len(), 1);
        assert_eq!(sta_ios[1].rx_eth[0], bcast);
        // STA1 must drop its own reflected broadcast.
        assert_eq!(sta_ios[0].rx_eth.len(), 0);
    }

    #[test]
    fn wpa2_psk_ap_sta_4way_gtk_mcs_ramp_ampdu_and_hw_sw_ccmp() {
        let ap_mac = [0x02, 0x30, 0x00, 0x00, 0x00, 0x01];
        let sta_mac = [0x02, 0x40, 0x00, 0x00, 0x00, 0x01];
        let ssid = b"openmac-wpa2";
        let pass = b"wpa2-test-passphrase";

        let mut ap_cfg = ApConfig::default();
        ap_cfg.own_mac = ap_mac;
        ap_cfg.ssid[..ssid.len()].copy_from_slice(ssid);
        ap_cfg.ssid_len = ssid.len();
        ap_cfg.passphrase[..pass.len()].copy_from_slice(pass);
        ap_cfg.passphrase_len = pass.len();
        ap_cfg.auth_mode = AuthMode::Wpa2Psk;
        ap_cfg.bandwidth = ChannelBandwidth::Bw40Above;
        ap_cfg.channel = 1;

        let mut ap = ApNode::new(ap_cfg);
        let mut ap_io = SimIo::new(ap_mac, 10);
        assert!(ap.start(1_000, &mut ap_io));

        let mut sta_cfg = StaConfig::default();
        sta_cfg.own_mac = sta_mac;
        sta_cfg.ssid[..ssid.len()].copy_from_slice(ssid);
        sta_cfg.ssid_len = ssid.len();
        sta_cfg.passphrase[..pass.len()].copy_from_slice(pass);
        sta_cfg.passphrase_len = pass.len();
        sta_cfg.auth_mode = AuthMode::Wpa2Psk;
        sta_cfg.bandwidth = ChannelBandwidth::Bw40Above;

        let mut stas = [StaNode::new(sta_cfg)];
        let mut sta_ios = [SimIo::new(sta_mac, 20)];
        stas[0].start(1_000, &mut sta_ios[0]);

        let mut dummy = SimIo::new(ZERO_MAC, 0);
        let mut t = 2_000i64;
        ap.tick(t, &mut ap_io);
        deliver_air(&mut dummy, &mut ap, &mut ap_io, &mut stas, &mut sta_ios, t + 500);
        assert!(stas[0].connect(t + 1_000, &mut sta_ios[0]));

        for _ in 0..10 {
            t += 3_000;
            ap.tick(t, &mut ap_io);
            stas[0].tick(t, &mut sta_ios[0]);
            deliver_air(&mut dummy, &mut ap, &mut ap_io, &mut stas, &mut sta_ios, t + 500);
        }

        assert_eq!(stas[0].state(), StaState::Connected);
        assert_eq!(ap.core.authorized_count(), 1);
        assert!(ap_io.hw_keys[0].is_some());
        assert!(sta_ios[0].hw_keys[0].is_some());
        assert_eq!(stas[0].ba.tx_state(&ap_mac, 0), TxBaState::Established);
        assert_eq!(ap.ba.tx_state(&sta_mac, 0), TxBaState::Established);

        // Ramp STA MCS up to MCS7 SGI via TX status feedback.
        for _ in 0..120 {
            let dec = stas[0].rates.select_rate(&ap_mac, t);
            stas[0].on_tx_status(
                &TxOutcome {
                    peer_mac: ap_mac,
                    rate: dec.phy_rate,
                    flags: 0,
                    retry_count: 0,
                    acked: true,
                    tx_ctx: 0,
                },
                t + 100,
            );
            t += 500;
        }
        let ramped = stas[0].rates.get_peer(&ap_mac).unwrap().current_rate();
        assert_eq!(ramped.phy_rate, PHY_RATE_MCS7_SGI);
        assert!(ramped.ht40);

        // Burst 8 frames STA -> AP (A-MPDU batching + HW/SW CCMP).
        for seq_i in 0..8u8 {
            let eth = make_eth(ap_mac, sta_mac, &[seq_i; 24]);
            assert!(stas[0].on_tx_ethernet(&eth, t + seq_i as i64 * 10, &mut sta_ios[0]));
        }
        assert_eq!(sta_ios[0].ampdu_batches, 1);
        deliver_air(&mut dummy, &mut ap, &mut ap_io, &mut stas, &mut sta_ios, t + 1_000);
        assert_eq!(ap_io.rx_eth.len(), 8);

        // Broadcast GTK encrypted Data from AP -> STA.
        let bcast = make_eth(BROADCAST_MAC, ap_mac, b"gtk-encrypted-bcast");
        assert!(ap.on_tx_ethernet(&bcast, t + 2_000, &mut ap_io));
        deliver_air(&mut dummy, &mut ap, &mut ap_io, &mut stas, &mut sta_ios, t + 2_500);
        assert_eq!(sta_ios[0].rx_eth.len(), 1);
        assert_eq!(sta_ios[0].rx_eth[0], bcast);
    }

    #[test]
    fn replay_window_allows_ooo_and_drops_duplicates_and_stale() {
        let mut w = ReplayWindow::new();
        assert!(w.check(10).is_ok());
        w.commit(10);
        // Duplicate rejected
        assert_eq!(w.check(10), Err(CryptoError::Replay));
        // Jump ahead to 20, then accept out-of-order 15 and 11
        assert!(w.check(20).is_ok());
        w.commit(20);
        assert!(w.check(15).is_ok());
        w.commit(15);
        assert_eq!(w.check(15), Err(CryptoError::Replay));
        assert!(w.check(11).is_ok());
        w.commit(11);
        // Already-seen 10 rejected
        assert_eq!(w.check(10), Err(CryptoError::Replay));
        // Boundary: 20 - 63 is still valid; jump to 100 invalidates 36
        w.commit(100);
        assert!(w.check(37).is_ok());
        assert_eq!(w.check(36), Err(CryptoError::Replay));
    }

    #[test]
    fn ap_deliver_data_mpdu_handles_ooo_duplicate_and_bad_mic() {
        let ap_mac = [0x02, 0x50, 0x00, 0x00, 0x00, 0x01];
        let sta_mac = [0x02, 0x60, 0x00, 0x00, 0x00, 0x01];
        let mut cfg = ApConfig::default();
        cfg.own_mac = ap_mac;
        cfg.auth_mode = AuthMode::Wpa2Psk;
        cfg.hw_crypto_enabled = false;

        let mut ap = ApNode::new(cfg);
        let mut io = SimIo::new(ap_mac, 42);
        ap.core.active = true;

        let tk = Key16::new([0x11; 16]);
        let mut ptk = Ptk::zeroed();
        ptk.tk = tk.clone();
        ap.core.clients[0].in_use = true;
        ap.core.clients[0].mac = sta_mac;
        ap.core.clients[0].aid = 1;
        ap.core.clients[0].state = ApClientState::Authorized;
        ap.core.clients[0].ptk = Some(ptk);

        let build_enc = |pn: u64, seq: u16| -> std::vec::Vec<u8> {
            let mut hdr = MacHeader::data_3addr(Some(0), true, false, ap_mac, sta_mac, ap_mac, seq);
            hdr.protected_frame = true;
            let mut hbuf = [0u8; 32];
            let hlen = {
                let mut hw = BufWriter::new(&mut hbuf);
                hdr.write(&mut hw).unwrap();
                hw.len()
            };
            let mut body = [0u8; 32];
            let blen = {
                let mut bw = BufWriter::new(&mut body);
                (LlcSnap { ethertype: 0x0800 }).write(&mut bw).unwrap();
                bw.write_bytes(b"hello").unwrap();
                bw.len()
            };
            let mut enc = [0u8; 128];
            let elen = ccmp_encrypt_frame(&tk, pn, 0, &hbuf[..hlen], &body[..blen], &mut enc).unwrap();
            enc[..elen].to_vec()
        };

        let meta = rx_meta(11);
        // Deliver PN=10 first, then out-of-order PN=9 -> both delivered, 0 decrypt errors.
        let f10 = build_enc(10, 10);
        let f9 = build_enc(9, 9);
        ap.on_rx_frame(&f10, &meta, RxCryptoStatus::None, 1_000, &mut io);
        ap.on_rx_frame(&f9, &meta, RxCryptoStatus::None, 1_100, &mut io);
        assert_eq!(io.rx_eth.len(), 2);
        assert_eq!(ap.core.stats.rx_decrypt_errors, 0);

        // Duplicate retry of PN=10 -> silently dropped, 0 decrypt errors.
        ap.on_rx_frame(&f10, &meta, RxCryptoStatus::None, 1_200, &mut io);
        assert_eq!(io.rx_eth.len(), 2);
        assert_eq!(ap.core.stats.rx_decrypt_errors, 0);

        // Forged MIC on PN=11 -> rejected, rx_decrypt_errors == 1, window NOT poisoned.
        let mut f11_bad = build_enc(11, 11);
        let last = f11_bad.len() - 1;
        f11_bad[last] ^= 0xff;
        ap.on_rx_frame(&f11_bad, &meta, RxCryptoStatus::None, 1_300, &mut io);
        assert_eq!(io.rx_eth.len(), 2);
        assert_eq!(ap.core.stats.rx_decrypt_errors, 1);

        // Authentic PN=11 still accepted afterward.
        let f11_ok = build_enc(11, 11);
        ap.on_rx_frame(&f11_ok, &meta, RxCryptoStatus::None, 1_400, &mut io);
        assert_eq!(io.rx_eth.len(), 3);
        assert_eq!(ap.core.stats.rx_decrypt_errors, 1);
    }

    #[test]
    fn ap_tracks_ps_mode_from_null_and_qos_null_frames() {
        let ap_mac = [0x02, 0x50, 0x00, 0x00, 0x00, 0x02];
        let sta_mac = [0x02, 0x60, 0x00, 0x00, 0x00, 0x02];
        let mut cfg = ApConfig::default();
        cfg.own_mac = ap_mac;
        cfg.auth_mode = AuthMode::Open;

        let mut ap = ApNode::new(cfg);
        let mut io = SimIo::new(ap_mac, 7);
        ap.core.active = true;
        ap.core.clients[0].in_use = true;
        ap.core.clients[0].mac = sta_mac;
        ap.core.clients[0].aid = 1;
        ap.core.clients[0].state = ApClientState::Authorized;

        let make_null = |subtype: u8, pm: bool| -> std::vec::Vec<u8> {
            let mut f = std::vec![0u8; if subtype == FC_STYPE_QOS_NULL { 26 } else { 24 }];
            f[0] = (FC_TYPE_DATA << 2) | (subtype << 4);
            f[1] = 0x01 | if pm { 0x10 } else { 0x00 }; // ToDS=1, PM
            f[4..10].copy_from_slice(&ap_mac);
            f[10..16].copy_from_slice(&sta_mac);
            f[16..22].copy_from_slice(&ap_mac);
            f
        };

        let meta = rx_meta(11);
        let qnull_sleep = make_null(FC_STYPE_QOS_NULL, true);
        ap.on_rx_frame(&qnull_sleep, &meta, RxCryptoStatus::None, 5_000, &mut io);
        assert!(ap.core.clients[0].ps_mode);
        assert_eq!(ap.core.clients[0].last_seen_us, 5_000);

        let null_wake = make_null(FC_STYPE_NULLFUNC, false);
        ap.on_rx_frame(&null_wake, &meta, RxCryptoStatus::None, 6_000, &mut io);
        assert!(!ap.core.clients[0].ps_mode);
        assert_eq!(ap.core.clients[0].last_seen_us, 6_000);
        assert_eq!(ap.core.stats.rx_decrypt_errors, 0);
    }

    #[test]
    fn ap_ps_queue_tim_pvb_ps_poll_more_data_wake_fifo_and_vif_ba() {
        let ap_mac = [0x02, 0x50, 0x00, 0x00, 0x00, 0x09];
        let sta_mac = [0x02, 0x60, 0x00, 0x00, 0x00, 0x09];
        let src_mac = [0x02, 0x70, 0x00, 0x00, 0x00, 0x01];
        let mut cfg = ApConfig::default();
        cfg.own_mac = ap_mac;
        cfg.hw_filter_slot = 1; // SoftAP VIF slot in MeshAp / ApSta
        cfg.auth_mode = AuthMode::Open;
        cfg.ssid[..7].copy_from_slice(b"ps-test");
        cfg.ssid_len = 7;

        let mut ap = ApNode::new(cfg);
        let mut io = SimIo::new(ap_mac, 19);
        assert!(ap.start(1_000, &mut io));
        io.tx_queue.clear();

        // Authorize client at slot 2 -> AID = 3.
        ap.core.clients[2].in_use = true;
        ap.core.clients[2].mac = sta_mac;
        ap.core.clients[2].aid = 3;
        ap.core.clients[2].state = ApClientState::Authorized;
        ap.rates.upsert_peer(
            &sta_mac,
            PeerRateCaps {
                ht_capable: true,
                ht40_capable: false,
                sgi_20: true,
                sgi_40: false,
            },
            -40,
            false,
            1_000,
        );

        let meta = rx_meta(1);

        // Verify ADDBA Request uses hw_ba_rx_setup_vif with cfg.hw_filter_slot = 1.
        let mut addba_buf = [0u8; 64];
        let addba_len = {
            let mut w = BufWriter::new(&mut addba_buf);
            BlockAckAction::AddbaReq {
                dialog_token: 1,
                ba_param_set: encode_ba_param_set(false, true, 0, 8),
                timeout: 0,
                starting_seq_ctrl: encode_ssc(0),
            }
            .build(&mut w, ap_mac, sta_mac, ap_mac, 1)
            .unwrap();
            w.len()
        };
        ap.on_rx_frame(&addba_buf[..addba_len], &meta, RxCryptoStatus::None, 1_500, &mut io);
        assert_eq!(io.last_ba_rx_vif, Some(1));
        io.tx_queue.clear();

        let make_null = |pm: bool| -> std::vec::Vec<u8> {
            let mut f = std::vec![0u8; 26];
            f[0] = (FC_TYPE_DATA << 2) | (FC_STYPE_QOS_NULL << 4);
            f[1] = 0x01 | if pm { 0x10 } else { 0x00 };
            f[4..10].copy_from_slice(&ap_mac);
            f[10..16].copy_from_slice(&sta_mac);
            f[16..22].copy_from_slice(&ap_mac);
            f
        };

        // (a) STA enters PM=1 -> unicast frames are buffered (not transmitted) and TIM AID bit 3 is set.
        ap.on_rx_frame(&make_null(true), &meta, RxCryptoStatus::None, 2_000, &mut io);
        assert!(ap.core.clients[2].ps_mode);

        // Unacked TX status while ps_mode == true must not penalise Minstrel rate control.
        let rate_before = ap.rates.select_rate(&sta_mac, 2_100).phy_rate;
        for _ in 0..8 {
            ap.on_tx_status(
                &TxOutcome {
                    peer_mac: sta_mac,
                    rate: rate_before,
                    flags: 0,
                    retry_count: 12,
                    acked: false,
                    tx_ctx: 0,
                },
                2_100,
            );
        }
        assert_eq!(ap.rates.select_rate(&sta_mac, 2_200).phy_rate, rate_before);

        let f1 = make_eth(sta_mac, src_mac, b"pkt-1");
        let f2 = make_eth(sta_mac, src_mac, b"pkt-2");
        assert!(ap.on_tx_ethernet(&f1, 2_500, &mut io));
        assert!(ap.on_tx_ethernet(&f2, 2_600, &mut io));
        assert!(io.tx_queue.is_empty());

        let tim = ap.core.build_tim_ie();
        assert!(tim.aid_is_set(3));
        assert!(!tim.aid_is_set(1));

        // (b) PS-Poll #1 drains pkt-1 with MoreData=1; PS-Poll #2 drains pkt-2 with MoreData=0.
        let mut psp_buf = [0u8; 32];
        let psp_len = {
            let mut w = BufWriter::new(&mut psp_buf);
            ControlFrame::ps_poll(3, ap_mac, sta_mac).write(&mut w).unwrap();
            w.len()
        };

        ap.on_rx_frame(&psp_buf[..psp_len], &meta, RxCryptoStatus::None, 3_000, &mut io);
        assert_eq!(io.tx_queue.len(), 1);
        let tx1 = io.tx_queue.remove(0);
        let (hdr1, hlen1) = MacHeader::parse(&tx1.payload).unwrap();
        assert!(hdr1.more_data);
        assert_eq!(&tx1.payload[hlen1 + 8..], b"pkt-1");
        assert!(ap.core.clients[2].ps_mode);
        assert!(ap.core.build_tim_ie().aid_is_set(3));

        ap.on_rx_frame(&psp_buf[..psp_len], &meta, RxCryptoStatus::None, 3_500, &mut io);
        assert_eq!(io.tx_queue.len(), 1);
        let tx2 = io.tx_queue.remove(0);
        let (hdr2, hlen2) = MacHeader::parse(&tx2.payload).unwrap();
        assert!(!hdr2.more_data);
        assert_eq!(&tx2.payload[hlen2 + 8..], b"pkt-2");
        assert!(!ap.core.build_tim_ie().aid_is_set(3));

        // (c) Buffer 3 frames while PM=1, then wake with PM=0 -> drains all 3 in FIFO order.
        for label in [b"wake-A".as_slice(), b"wake-B".as_slice(), b"wake-C".as_slice()] {
            let eth = make_eth(sta_mac, src_mac, label);
            assert!(ap.on_tx_ethernet(&eth, 4_000, &mut io));
        }
        assert!(io.tx_queue.is_empty());
        assert!(ap.core.build_tim_ie().aid_is_set(3));

        ap.on_rx_frame(&make_null(false), &meta, RxCryptoStatus::None, 4_500, &mut io);
        assert!(!ap.core.clients[2].ps_mode);
        assert!(!ap.core.build_tim_ie().aid_is_set(3));
        assert_eq!(io.tx_queue.len(), 3);

        let (wh0, whl0) = MacHeader::parse(&io.tx_queue[0].payload).unwrap();
        let (wh1, whl1) = MacHeader::parse(&io.tx_queue[1].payload).unwrap();
        let (wh2, whl2) = MacHeader::parse(&io.tx_queue[2].payload).unwrap();
        assert!(wh0.more_data);
        assert!(wh1.more_data);
        assert!(!wh2.more_data);
        assert_eq!(&io.tx_queue[0].payload[whl0 + 8..], b"wake-A");
        assert_eq!(&io.tx_queue[1].payload[whl1 + 8..], b"wake-B");
        assert_eq!(&io.tx_queue[2].payload[whl2 + 8..], b"wake-C");
    }

    #[test]
    fn ap_qos_null_at_win_start_prevents_rx_ba_reorder_stall() {
        let ap_mac = [0x02, 0x50, 0x00, 0x00, 0x00, 0x0A];
        let sta_mac = [0x02, 0x60, 0x00, 0x00, 0x00, 0x0A];
        let dst_mac = [0x02, 0x70, 0x00, 0x00, 0x00, 0x0A];
        let mut cfg = ApConfig::default();
        cfg.own_mac = ap_mac;
        cfg.auth_mode = AuthMode::Open;
        cfg.ssid[..8].copy_from_slice(b"qos-null");
        cfg.ssid_len = 8;

        let mut ap = ApNode::new(cfg);
        let mut io = SimIo::new(ap_mac, 77);
        assert!(ap.start(1_000, &mut io));
        ap.core.clients[0].in_use = true;
        ap.core.clients[0].mac = sta_mac;
        ap.core.clients[0].aid = 1;
        ap.core.clients[0].state = ApClientState::Authorized;

        // Establish RX BA session on TID 0 starting at SSN = 50.
        ap.ba.handle_addba_request(sta_mac, 0, 1, 50, 8, 0, 1_500);
        assert_eq!(ap.ba.rx_win_start(&sta_mac, 0), Some(50));

        let meta = rx_meta(1);

        // Phone sends QoS Null (PM=1 -> PM=0) at seq = 50 (win_start), TID = 0.
        let mut qnull = [0u8; 26];
        qnull[0] = (FC_TYPE_DATA << 2) | (FC_STYPE_QOS_NULL << 4);
        qnull[1] = 0x01; // ToDS=1, PM=0
        qnull[4..10].copy_from_slice(&ap_mac);
        qnull[10..16].copy_from_slice(&sta_mac);
        qnull[16..22].copy_from_slice(&ap_mac);
        let sc_50 = 50u16 << 4;
        qnull[22..24].copy_from_slice(&sc_50.to_le_bytes());
        ap.on_rx_frame(&qnull, &meta, RxCryptoStatus::None, 2_000, &mut io);
        assert_eq!(ap.ba.rx_win_start(&sta_mac, 0), Some(51));

        // Phone immediately sends QoS Data at seq = 51 -> must deliver to netif immediately!
        let mut data_buf = [0u8; 64];
        let data_len = {
            let mut w = BufWriter::new(&mut data_buf);
            let hdr = MacHeader::data_3addr(Some(0), true, false, ap_mac, sta_mac, dst_mac, 51);
            hdr.write(&mut w).unwrap();
            (LlcSnap { ethertype: 0x0800 }).write(&mut w).unwrap();
            w.write_bytes(b"post-qnull").unwrap();
            w.len()
        };
        ap.on_rx_frame(&data_buf[..data_len], &meta, RxCryptoStatus::None, 2_100, &mut io);
        assert_eq!(io.rx_eth.len(), 1);
        assert_eq!(&io.rx_eth[0][14..], b"post-qnull");
        assert_eq!(ap.ba.rx_win_start(&sta_mac, 0), Some(52));
        assert_eq!(ap.ba.rx_pool_used(), 0);
    }

    #[test]
    fn ap_ampdu_disabled_declines_addba_without_installing_ba_or_hw_rx_ba() {
        let ap_mac = [0x02, 0x50, 0x00, 0x00, 0x00, 0x0B];
        let sta_mac = [0x02, 0x60, 0x00, 0x00, 0x00, 0x0B];
        let mut cfg = ApConfig::default();
        cfg.own_mac = ap_mac;
        cfg.hw_filter_slot = 1;
        cfg.auth_mode = AuthMode::Open;
        cfg.ht_enabled = true;
        cfg.ampdu_enabled = false;
        cfg.ssid[..9].copy_from_slice(b"no-ampdu!");
        cfg.ssid_len = 9;

        let mut ap = ApNode::new(cfg);
        let mut io = SimIo::new(ap_mac, 88);
        assert!(ap.start(1_000, &mut io));
        io.tx_queue.clear();

        // Authorize an HT-capable client: must NOT initiate outgoing ADDBA when ampdu_enabled == false.
        ap.core.clients[0].in_use = true;
        ap.core.clients[0].mac = sta_mac;
        ap.core.clients[0].aid = 1;
        ap.core.clients[0].rate_caps = PeerRateCaps {
            ht_capable: true,
            ht40_capable: false,
            sgi_20: true,
            sgi_40: false,
        };
        ap.core
            .authorize_client(0, 1_200, &mut io, &mut ap.rates, &mut ap.ba);
        assert_eq!(ap.core.stats.addba_tx, 0);
        assert!(io.tx_queue.is_empty());

        // Incoming ADDBA Request must be declined (status 37) without calling hw_ba_rx_setup_vif.
        let mut addba_buf = [0u8; 64];
        let addba_len = {
            let mut w = BufWriter::new(&mut addba_buf);
            BlockAckAction::AddbaReq {
                dialog_token: 9,
                ba_param_set: encode_ba_param_set(false, true, 0, 8),
                timeout: 0,
                starting_seq_ctrl: encode_ssc(0),
            }
            .build(&mut w, ap_mac, sta_mac, ap_mac, 1)
            .unwrap();
            w.len()
        };
        ap.on_rx_frame(
            &addba_buf[..addba_len],
            &rx_meta(1),
            RxCryptoStatus::None,
            1_500,
            &mut io,
        );
        assert_eq!(io.last_ba_rx_vif, None);
        assert_eq!(ap.ba.rx_state(&sta_mac, 0), RxBaState::Idle);
        assert_eq!(io.tx_queue.len(), 1);
        let (_, hlen) = MacHeader::parse(&io.tx_queue[0].payload).unwrap();
        match BlockAckAction::parse_body(&io.tx_queue[0].payload[hlen..]).unwrap() {
            BlockAckAction::AddbaResp {
                dialog_token,
                status_code,
                ..
            } => {
                assert_eq!(dialog_token, 9);
                assert_eq!(status_code, crate::ampdu::BA_STATUS_DECLINED);
            }
            other => panic!("expected AddbaResp, got {:?}", other),
        }
    }

    #[test]
    fn ap_ccmp_amsdu_unpacks_two_large_subframes_and_blocks_fragattacks_da() {
        let ap_mac = [0x02, 0x50, 0x00, 0x00, 0x00, 0x0C];
        let sta_mac = [0x02, 0x60, 0x00, 0x00, 0x00, 0x0C];
        let gw_mac = [0x02, 0x70, 0x00, 0x00, 0x00, 0x01];
        let mut cfg = ApConfig::default();
        cfg.own_mac = ap_mac;
        cfg.auth_mode = AuthMode::Wpa2Psk;
        cfg.hw_crypto_enabled = false;

        let mut ap = ApNode::new(cfg);
        let mut io = SimIo::new(ap_mac, 123);
        ap.core.active = true;

        let tk = Key16::new([0x42; 16]);
        let mut ptk = Ptk::zeroed();
        ptk.tk = tk.clone();
        ap.core.clients[0].in_use = true;
        ap.core.clients[0].mac = sta_mac;
        ap.core.clients[0].aid = 1;
        ap.core.clients[0].state = ApClientState::Authorized;
        ap.core.clients[0].ptk = Some(ptk);

        let append_subframe =
            |out: &mut std::vec::Vec<u8>, da: MacAddr, sa: MacAddr, payload: &[u8], with_pad: bool| {
                let sub_len = (8 + payload.len()) as u16;
                out.extend_from_slice(&da);
                out.extend_from_slice(&sa);
                out.extend_from_slice(&sub_len.to_be_bytes());
                let mut llc = [0u8; 8];
                let mut lw = BufWriter::new(&mut llc);
                (LlcSnap { ethertype: 0x0800 }).write(&mut lw).unwrap();
                out.extend_from_slice(&llc);
                out.extend_from_slice(payload);
                if with_pad {
                    let pad = (4 - ((14 + sub_len as usize) & 3)) & 3;
                    out.resize(out.len() + pad, 0);
                }
            };

        let build_amsdu_mpdu = |pn: u64, seq: u16, amsdu_body: &[u8]| -> std::vec::Vec<u8> {
            let mut hdr = MacHeader::data_3addr(Some(0), true, false, ap_mac, sta_mac, ap_mac, seq);
            hdr.qos_ctrl = Some(QOS_AMSDU_PRESENT);
            hdr.protected_frame = true;
            let mut hbuf = [0u8; 32];
            let hlen = {
                let mut hw = BufWriter::new(&mut hbuf);
                hdr.write(&mut hw).unwrap();
                hw.len()
            };
            let mut enc = std::vec![0u8; hlen + 8 + amsdu_body.len() + 8];
            let elen = ccmp_encrypt_frame(&tk, pn, 0, &hbuf[..hlen], amsdu_body, &mut enc).unwrap();
            enc.truncate(elen);
            enc
        };

        // 1) Valid 2 x 1460 B TCP-segment A-MSDU (~2964 B plaintext) decrypts into ApCore.rx_plain_buf
        // and delivers both Ethernet frames cleanly.
        let seg1 = [0xA1u8; 1460];
        let seg2 = [0xB2u8; 1460];
        let mut amsdu_ok = std::vec::Vec::new();
        append_subframe(&mut amsdu_ok, gw_mac, sta_mac, &seg1, true);
        append_subframe(&mut amsdu_ok, gw_mac, sta_mac, &seg2, false);
        let mpdu_ok = build_amsdu_mpdu(1, 1, &amsdu_ok);

        let meta = rx_meta(11);
        ap.on_rx_frame(&mpdu_ok, &meta, RxCryptoStatus::None, 2_000, &mut io);
        assert_eq!(ap.core.stats.rx_decrypt_errors, 0);
        assert_eq!(ap.core.stats.rx_data, 2);
        assert_eq!(io.rx_eth.len(), 2);
        assert_eq!(&io.rx_eth[0][0..6], &gw_mac);
        assert_eq!(&io.rx_eth[0][6..12], &sta_mac);
        assert_eq!(&io.rx_eth[0][14..], &seg1);
        assert_eq!(&io.rx_eth[1][14..], &seg2);

        // 2) CVE-2020-24588 FragAttacks check: A-MSDU with DA == aa:aa:03:00:00:00 must be dropped.
        let mut amsdu_frag = std::vec::Vec::new();
        append_subframe(
            &mut amsdu_frag,
            FRAGATTACKS_RFC1042_DA,
            sta_mac,
            b"spoofed",
            true,
        );
        append_subframe(&mut amsdu_frag, gw_mac, sta_mac, b"after-spoof", false);
        let mpdu_frag = build_amsdu_mpdu(2, 2, &amsdu_frag);
        ap.on_rx_frame(&mpdu_frag, &meta, RxCryptoStatus::None, 3_000, &mut io);
        assert_eq!(io.rx_eth.len(), 2);
        assert_eq!(ap.core.stats.rx_data, 2);
    }

    #[test]
    fn ap_ps_pool_64_tail_drop_retains_on_tx_backpressure_and_paces_drain_across_ticks() {
        let ap_mac = [0x02, 0x50, 0x00, 0x00, 0x00, 0x0D];
        let sta_mac = [0x02, 0x60, 0x00, 0x00, 0x00, 0x0D];
        let src_mac = [0x02, 0x70, 0x00, 0x00, 0x00, 0x0D];
        let mut cfg = ApConfig::default();
        cfg.own_mac = ap_mac;
        cfg.auth_mode = AuthMode::Open;
        cfg.ampdu_enabled = false;
        cfg.beacon_interval_tu = 1000;
        cfg.ssid[..8].copy_from_slice(b"ps-paced");
        cfg.ssid_len = 8;

        // Allocate zeroed ApNode directly on the heap to avoid large stack frames in host tests.
        let mut ap: std::boxed::Box<ApNode<SimIo>> = unsafe {
            let layout = std::alloc::Layout::new::<ApNode<SimIo>>();
            let ptr = std::alloc::alloc_zeroed(layout) as *mut ApNode<SimIo>;
            assert!(!ptr.is_null());
            std::boxed::Box::from_raw(ptr)
        };
        ap.init(cfg, 0);
        let mut io = SimIo::new(ap_mac, 55);
        assert!(ap.start(1_000, &mut io));
        ap.core.next_beacon_us = 10_000_000;
        io.tx_queue.clear();

        ap.core.clients[0].in_use = true;
        ap.core.clients[0].mac = sta_mac;
        ap.core.clients[0].aid = 1;
        ap.core.clients[0].state = ApClientState::Authorized;
        ap.rates.upsert_peer(
            &sta_mac,
            PeerRateCaps {
                ht_capable: true,
                ht40_capable: false,
                sgi_20: true,
                sgi_40: false,
            },
            -45,
            false,
            1_000,
        );

        let meta = rx_meta(11);
        let make_null = |pm: bool| -> std::vec::Vec<u8> {
            let mut f = std::vec![0u8; 26];
            f[0] = (FC_TYPE_DATA << 2) | (FC_STYPE_QOS_NULL << 4);
            f[1] = 0x01 | if pm { 0x10 } else { 0x00 };
            f[4..10].copy_from_slice(&ap_mac);
            f[10..16].copy_from_slice(&sta_mac);
            f[16..22].copy_from_slice(&ap_mac);
            f
        };

        // Enter PM=1 at t = 10_000 us -> records last_ps_enter_us = 10_000.
        ap.on_rx_frame(&make_null(true), &meta, RxCryptoStatus::None, 10_000, &mut io);
        assert!(ap.core.clients[0].ps_mode);
        assert_eq!(ap.core.clients[0].last_ps_enter_us, 10_000);

        // Enqueue 64 frames -> all 64 succeed; 65th tail-drops without overwriting packet 0!
        for i in 0..PS_POOL_SIZE {
            let eth = make_eth(sta_mac, src_mac, &[i as u8; 8]);
            assert!(ap.on_tx_ethernet(&eth, 11_000 + i as i64, &mut io));
        }
        assert_eq!(ap.core.ps_queued_count(0), 64);
        let overflow = make_eth(sta_mac, src_mac, &[0xFE; 8]);
        assert!(!ap.on_tx_ethernet(&overflow, 12_000, &mut io));
        assert_eq!(ap.core.ps_queued_count(0), 64);

        // Simulate transient HW TX slot backpressure (`tx_80211` -> Err):
        // PS-Poll and PM=0 wake MUST retain all 64 frames in `ps_pool` without deleting them!
        io.fail_tx_80211 = true;
        let mut psp_buf = [0u8; 32];
        let psp_len = {
            let mut w = BufWriter::new(&mut psp_buf);
            ControlFrame::ps_poll(1, ap_mac, sta_mac).write(&mut w).unwrap();
            w.len()
        };
        ap.on_rx_frame(&psp_buf[..psp_len], &meta, RxCryptoStatus::None, 13_000, &mut io);
        assert_eq!(ap.core.ps_queued_count(0), 64);

        // Wake with PM=0 at t = 15_000 while TX is still failing -> ps_mode clears, 0 packets lost!
        ap.on_rx_frame(&make_null(false), &meta, RxCryptoStatus::None, 15_000, &mut io);
        assert!(!ap.core.clients[0].ps_mode);
        assert_eq!(ap.core.ps_queued_count(0), 64);

        // In-flight un-ACKed TX status within 30 ms of last_ps_enter_us (t = 25_000 < 40_000)
        // must be ignored even after PM=0 wake so Minstrel does not crash.
        let rate_before = ap.rates.select_rate(&sta_mac, 25_000).phy_rate;
        for _ in 0..8 {
            ap.on_tx_status(
                &TxOutcome {
                    peer_mac: sta_mac,
                    rate: rate_before,
                    flags: 0,
                    retry_count: 5,
                    acked: false,
                    tx_ctx: 0,
                },
                25_000,
            );
        }
        assert_eq!(ap.rates.select_rate(&sta_mac, 26_000).phy_rate, rate_before);

        // Clear TX backpressure: each tick drains at most 6 frames in strict FIFO order (0..64).
        io.fail_tx_80211 = false;
        let mut t = 30_000i64;
        ap.tick(t, &mut io);
        assert_eq!(io.tx_queue.len(), PS_DRAIN_BATCH_LIMIT);
        assert_eq!(ap.core.ps_queued_count(0), 64 - PS_DRAIN_BATCH_LIMIT);

        while ap.core.ps_queued_count(0) > 0 {
            t += 1_000;
            ap.tick(t, &mut io);
        }
        assert_eq!(io.tx_queue.len(), 64);
        for (i, tx) in io.tx_queue.iter().enumerate() {
            assert_eq!(tx.tx_retries_limit, 10);
            let (hdr, hlen) = MacHeader::parse(&tx.payload).unwrap();
            assert_eq!(hdr.more_data, i < 63);
            assert_eq!(&tx.payload[hlen + 8..], &[i as u8; 8]);
        }
    }

    #[test]
    fn ap_beacon_probe_resp_and_assoc_resp_advertise_wmm_param_ie_with_ht() {
        let ap_mac = [0x02, 0x50, 0x00, 0x00, 0x00, 0x0E];
        let sta_mac = [0x02, 0x60, 0x00, 0x00, 0x00, 0x0E];
        let mut cfg = ApConfig::default();
        cfg.own_mac = ap_mac;
        cfg.auth_mode = AuthMode::Open;
        cfg.ht_enabled = true;
        cfg.channel = 11;
        cfg.ssid[..6].copy_from_slice(b"wmm-ap");
        cfg.ssid_len = 6;

        let mut ap: std::boxed::Box<ApNode<SimIo>> = unsafe {
            let layout = std::alloc::Layout::new::<ApNode<SimIo>>();
            let ptr = std::alloc::alloc_zeroed(layout) as *mut ApNode<SimIo>;
            assert!(!ptr.is_null());
            std::boxed::Box::from_raw(ptr)
        };
        ap.init(cfg, 0);
        let mut io = SimIo::new(ap_mac, 71);
        assert!(ap.start(1_000, &mut io));

        let mut expected_wmm_ie = [0u8; 26];
        expected_wmm_ie[0] = crate::frame::EID_VENDOR_SPECIFIC;
        expected_wmm_ie[1] = 24;
        expected_wmm_ie[2..26].copy_from_slice(&crate::frame::WMM_PARAM_OUI_PAYLOAD);

        let has_subslice = |hay: &[u8], needle: &[u8]| -> bool {
            hay.windows(needle.len()).any(|w| w == needle)
        };

        // 1) Beacon emitted on tick contains HT Cap, HT Op, and WMM Parameter IE.
        io.tx_queue.clear();
        ap.tick(2_000, &mut io);
        assert_eq!(io.tx_queue.len(), 1);
        let bcn_raw = &io.tx_queue[0].payload;
        let (_, bcn_hlen) = MacHeader::parse(bcn_raw).unwrap();
        let bcn_parsed = BeaconFrame::parse_body(&bcn_raw[bcn_hlen..]).unwrap();
        assert!(bcn_parsed.ht_cap.is_some());
        assert!(bcn_parsed.ht_op.is_some());
        assert!(has_subslice(&bcn_raw[bcn_hlen + 12..], &expected_wmm_ie));

        // 2) Probe Response contains HT Cap, HT Op, and WMM Parameter IE.
        io.tx_queue.clear();
        let mut preq_buf = [0u8; 128];
        let preq_len = {
            let mut w = BufWriter::new(&mut preq_buf);
            ProbeReqFrame {
                ssid: Some(SsidIe::from_bytes(b"wmm-ap").unwrap()),
                supp_rates: None,
                ext_rates: None,
                ht_cap: Some(HtCapIe::esp32_ht20()),
                mesh_id: None,
            }
            .build(&mut w, ap_mac, sta_mac, ap_mac, 1)
            .unwrap();
            w.len()
        };
        let meta = rx_meta(11);
        ap.on_rx_frame(&preq_buf[..preq_len], &meta, RxCryptoStatus::None, 3_000, &mut io);
        assert_eq!(io.tx_queue.len(), 1);
        let presp_raw = &io.tx_queue[0].payload;
        let (_, presp_hlen) = MacHeader::parse(presp_raw).unwrap();
        let presp_parsed = BeaconFrame::parse_body(&presp_raw[presp_hlen..]).unwrap();
        assert!(presp_parsed.ht_cap.is_some());
        assert!(presp_parsed.ht_op.is_some());
        assert!(has_subslice(&presp_raw[presp_hlen + 12..], &expected_wmm_ie));

        // 3) Open Auth + AssocReq -> AssocResp contains HT Cap, HT Op, and WMM Parameter IE.
        io.tx_queue.clear();
        let mut auth_buf = [0u8; 64];
        let auth_len = {
            let mut w = BufWriter::new(&mut auth_buf);
            AuthFrame::Open {
                auth_seq: 1,
                status_code: 0,
            }
            .build(&mut w, ap_mac, sta_mac, ap_mac, 2)
            .unwrap();
            w.len()
        };
        ap.on_rx_frame(&auth_buf[..auth_len], &meta, RxCryptoStatus::None, 4_000, &mut io);
        io.tx_queue.clear();

        let mut areq_buf = [0u8; 128];
        let areq_len = {
            let mut w = BufWriter::new(&mut areq_buf);
            AssocReqFrame {
                is_reassoc: false,
                capability: CAP_ESS,
                listen_interval: 10,
                current_ap: None,
                ssid: Some(SsidIe::from_bytes(b"wmm-ap").unwrap()),
                supp_rates: None,
                ext_rates: None,
                rsn: None,
                rsnx: None,
                ht_cap: Some(HtCapIe::esp32_ht20()),
            }
            .build(&mut w, ap_mac, sta_mac, ap_mac, 3)
            .unwrap();
            w.len()
        };
        ap.on_rx_frame(&areq_buf[..areq_len], &meta, RxCryptoStatus::None, 5_000, &mut io);
        assert!(!io.tx_queue.is_empty());
        let aresp_raw = &io.tx_queue[0].payload;
        let (_, aresp_hlen) = MacHeader::parse(aresp_raw).unwrap();
        let aresp_parsed = AssocRespFrame::parse_body(&aresp_raw[aresp_hlen..], false).unwrap();
        assert_eq!(aresp_parsed.status_code, STATUS_SUCCESS);
        assert!(aresp_parsed.ht_cap.is_some());
        assert!(aresp_parsed.ht_op.is_some());
        assert!(has_subslice(&aresp_raw[aresp_hlen + 6..], &expected_wmm_ie));
    }

    #[test]
    fn ap_ps_wake_preserves_strict_fifo_on_new_arrivals_during_partial_drain_and_sets_more_data() {
        assert_eq!(PS_QUEUE_EXPIRE_US, 2_000_000);
        assert_eq!(PS_DRAIN_BATCH_LIMIT, 32);

        let ap_mac = [0x02, 0x50, 0x00, 0x00, 0x00, 0x0F];
        let sta_mac = [0x02, 0x60, 0x00, 0x00, 0x00, 0x0F];
        let src_mac = [0x02, 0x70, 0x00, 0x00, 0x00, 0x0F];
        let mut cfg = ApConfig::default();
        cfg.own_mac = ap_mac;
        cfg.auth_mode = AuthMode::Open;
        cfg.ampdu_enabled = false;
        cfg.beacon_interval_tu = 1000;
        cfg.ssid[..7].copy_from_slice(b"ps-fifo");
        cfg.ssid_len = 7;

        // Heap-zero ApNode to keep host test thread stack usage minimal.
        let mut ap: std::boxed::Box<ApNode<SimIo>> = unsafe {
            let layout = std::alloc::Layout::new::<ApNode<SimIo>>();
            let ptr = std::alloc::alloc_zeroed(layout) as *mut ApNode<SimIo>;
            assert!(!ptr.is_null());
            std::boxed::Box::from_raw(ptr)
        };
        ap.init(cfg, 0);
        let mut io = SimIo::new(ap_mac, 88);
        assert!(ap.start(1_000, &mut io));
        io.tx_queue.clear();

        ap.core.clients[0].in_use = true;
        ap.core.clients[0].mac = sta_mac;
        ap.core.clients[0].aid = 1;
        ap.core.clients[0].state = ApClientState::Authorized;
        ap.rates.upsert_peer(
            &sta_mac,
            PeerRateCaps {
                ht_capable: true,
                ht40_capable: false,
                sgi_20: true,
                sgi_40: false,
            },
            -48,
            false,
            1_000,
        );

        // 1) Verify `external_tim_mask` advertises AID 1 in Beacon TIM IE even when `ps_pool` is empty.
        ap.core.external_tim_mask = 1 << 0;
        ap.core.next_beacon_us = 1_500;
        ap.tick(1_500, &mut io);
        assert_eq!(io.tx_queue.len(), 1);
        {
            let bcn_raw = &io.tx_queue[0].payload;
            let (_, bcn_hlen) = MacHeader::parse(bcn_raw).unwrap();
            let bcn = BeaconFrame::parse_body(&bcn_raw[bcn_hlen..]).unwrap();
            let tim = bcn.tim.expect("beacon must carry TIM IE");
            assert_ne!(
                tim.partial_virtual_bitmap[0] & (1 << 1),
                0,
                "AID 1 TIM bit must be set when external_tim_mask marks client 0"
            );
        }
        ap.core.external_tim_mask = 0;
        ap.core.next_beacon_us = 100_000_000;
        io.tx_queue.clear();

        let meta = rx_meta(11);
        let make_null = |pm: bool| -> std::vec::Vec<u8> {
            let mut f = std::vec![0u8; 26];
            f[0] = (FC_TYPE_DATA << 2) | (FC_STYPE_QOS_NULL << 4);
            f[1] = 0x01 | if pm { 0x10 } else { 0x00 };
            f[4..10].copy_from_slice(&ap_mac);
            f[10..16].copy_from_slice(&sta_mac);
            f[16..22].copy_from_slice(&ap_mac);
            f
        };

        // 2) Enter PM=1 and verify frames survive +1.5 s (> old 500 ms) and expire past 2.0 s.
        ap.on_rx_frame(&make_null(true), &meta, RxCryptoStatus::None, 10_000, &mut io);
        assert!(ap.is_ap_client_sleeping(&sta_mac));
        assert!(!ap.has_awake_ps_pending());

        let probe_eth = make_eth(sta_mac, src_mac, &[0xAB; 8]);
        assert!(ap.on_tx_ethernet(&probe_eth, 10_500, &mut io));
        assert_eq!(ap.core.ps_queued_count(0), 1);
        ap.tick(1_510_500, &mut io);
        assert_eq!(
            ap.core.ps_queued_count(0),
            1,
            "PS frame must survive 1.5 s Android DTIM sleep"
        );
        ap.tick(2_010_501, &mut io);
        assert_eq!(ap.core.ps_queued_count(0), 0);
        io.tx_queue.clear();

        // 3) Enqueue 40 frames (0..40, exceeding PS_DRAIN_BATCH_LIMIT = 32) while sleeping.
        let mut t = 2_020_000i64;
        for i in 0u8..40 {
            let eth = make_eth(sta_mac, src_mac, &[i; 8]);
            assert!(ap.on_tx_ethernet(&eth, t + i as i64, &mut io));
        }
        assert_eq!(ap.core.ps_queued_count(0), 40);
        assert!(ap.is_ap_client_sleeping(&sta_mac));
        assert!(!ap.has_awake_ps_pending());

        // 4) Client wakes (`PM=0`): first batch of 32 frames (0..32) drains; 8 (32..40) remain.
        t = 2_025_000;
        ap.on_rx_frame(&make_null(false), &meta, RxCryptoStatus::None, t, &mut io);
        assert!(!ap.is_ap_client_sleeping(&sta_mac));
        assert!(ap.has_awake_ps_pending());
        assert_eq!(io.tx_queue.len(), PS_DRAIN_BATCH_LIMIT);
        assert_eq!(ap.core.ps_queued_count(0), 40 - PS_DRAIN_BATCH_LIMIT);

        // 5) New download frame 40 arrives BEFORE `tick()` finishes draining 32..40:
        //    it MUST enqueue behind 32..40 and drain from the head rather than bypassing!
        let late_eth = make_eth(sta_mac, src_mac, &[40u8; 8]);
        assert!(ap.on_tx_ethernet(&late_eth, t + 100, &mut io));
        assert_eq!(ap.core.ps_queued_count(0), 0);
        assert!(!ap.has_awake_ps_pending());
        assert_eq!(io.tx_queue.len(), 41);

        let mut prev_seq: Option<u16> = None;
        for (i, tx) in io.tx_queue.iter().enumerate() {
            let (hdr, hlen) = MacHeader::parse(&tx.payload).unwrap();
            assert_eq!(
                hdr.more_data,
                i < 40,
                "frame {i} must set MoreData iff backlog remains"
            );
            assert_eq!(
                &tx.payload[hlen + 8..],
                &[i as u8; 8],
                "frame {i} arrived out of FIFO order"
            );
            let seq = u16::from_le_bytes([tx.payload[22], tx.payload[23]]) >> 4;
            if let Some(p) = prev_seq {
                assert_eq!(seq, (p + 1) & 0x0fff);
            }
            prev_seq = Some(seq);
        }
    }

    #[test]
    fn ap_compressed_ba_uses_no_ack_and_failed_ampdu_schedules_bar_and_resyncs_hw_ba() {
        let ap_mac = [0x02, 0x51, 0x00, 0x00, 0x00, 0x01];
        let sta_mac = [0x02, 0x61, 0x00, 0x00, 0x00, 0x02];
        let mut cfg = ApConfig::default();
        cfg.own_mac = ap_mac;
        cfg.hw_filter_slot = 1;
        cfg.auth_mode = AuthMode::Open;
        cfg.beacon_interval_tu = 1000;
        cfg.ssid[..6].copy_from_slice(b"ba-fix");
        cfg.ssid_len = 6;

        #[cfg(openmac_target_esp32s3)]
        assert_eq!(cfg.ba_win_size, 32);

        let mut ap: std::boxed::Box<ApNode<SimIo>> = unsafe {
            let layout = std::alloc::Layout::new::<ApNode<SimIo>>();
            let ptr = std::alloc::alloc_zeroed(layout) as *mut ApNode<SimIo>;
            assert!(!ptr.is_null());
            std::boxed::Box::from_raw(ptr)
        };
        ap.init(cfg, 0);
        let mut io = SimIo::new(ap_mac, 99);
        assert!(ap.start(1_000, &mut io));
        io.tx_queue.clear();

        ap.core.clients[0].in_use = true;
        ap.core.clients[0].mac = sta_mac;
        ap.core.clients[0].aid = 1;
        ap.core.clients[0].state = ApClientState::Authorized;

        // Establish RX BA at SSN = 10 and TX BA at SSN = 0 (advanced to next_seq = 8).
        let _ = ap
            .ba
            .handle_addba_request(sta_mac, 0, 1, 10, DEFAULT_BA_WIN_SIZE, 0, 1_000);
        for _ in 0..8 {
            let _ = ap.ba.assign_tx_seq(&sta_mac, 0);
        }
        let addba_tx = ap.ba.initiate_addba(sta_mac, 0, DEFAULT_BA_WIN_SIZE, 0, 1_000).unwrap();
        assert!(ap.ba.handle_addba_response(
            &sta_mac,
            0,
            addba_tx.dialog_token,
            0,
            DEFAULT_BA_WIN_SIZE,
            0,
            1_500,
        ));
        io.ba_rx_setups.clear();

        // 1) Non-advancing BAR (SSN = 10) emits Compressed BA (0x94) with NO_ACK + retries=1, no HW resync.
        let mut bar_buf = [0u8; 32];
        let bar_len = {
            let mut w = BufWriter::new(&mut bar_buf);
            ControlFrame::compressed_bar(ap_mac, sta_mac, 0, 10)
                .write(&mut w)
                .unwrap();
            w.len()
        };
        let meta = rx_meta(1);
        ap.on_rx_frame(&bar_buf[..bar_len], &meta, RxCryptoStatus::None, 2_000, &mut io);
        assert_eq!(io.tx_queue.len(), 1);
        assert_eq!(io.tx_queue[0].payload[0], 0x94);
        assert_eq!(io.tx_queue[0].flags, sys::RS_TX_FLAG_NO_ACK as u8);
        assert_eq!(io.tx_queue[0].tx_retries_limit, 1);
        assert!(io.ba_rx_setups.is_empty());
        io.tx_queue.clear();

        // 2) Advancing BAR (SSN = 15 > 10) triggers hw_ba_rx_setup_vif(..., 15, 64) + NO_ACK BA.
        let bar2_len = {
            let mut w = BufWriter::new(&mut bar_buf);
            ControlFrame::compressed_bar(ap_mac, sta_mac, 0, 15)
                .write(&mut w)
                .unwrap();
            w.len()
        };
        ap.on_rx_frame(&bar2_len.min(bar_buf.len()).pipe_slice(&bar_buf), &meta, RxCryptoStatus::None, 3_000, &mut io);
        assert_eq!(io.ba_rx_setups, vec![(1, sta_mac, 0, 15, 64)]);
        assert_eq!(io.tx_queue.len(), 1);
        assert_eq!(io.tx_queue[0].payload[0], 0x94);
        assert_eq!(io.tx_queue[0].flags, sys::RS_TX_FLAG_NO_ACK as u8);
        assert_eq!(io.tx_queue[0].tx_retries_limit, 1);
        io.tx_queue.clear();
        io.ba_rx_setups.clear();

        // 3) Buffer out-of-order QoS Data at seq = 16 (gap at 15), age out after 15 ms -> HW BA resync to 17.
        let mut qos_buf = [0u8; 64];
        let qos_len = {
            let mut w = BufWriter::new(&mut qos_buf);
            MacHeader::data_3addr(Some(0), true, false, ap_mac, sta_mac, ap_mac, 16)
                .write(&mut w)
                .unwrap();
            (LlcSnap { ethertype: 0x0800 }).write(&mut w).unwrap();
            w.write_bytes(&[0x42; 8]).unwrap();
            w.len()
        };
        ap.on_rx_frame(&qos_buf[..qos_len], &meta, RxCryptoStatus::None, 4_000, &mut io);
        assert!(io.ba_rx_setups.is_empty());
        ap.tick(19_500, &mut io);
        assert_eq!(io.ba_rx_setups, vec![(1, sta_mac, 0, 17, 64)]);
        io.ba_rx_setups.clear();
        io.tx_queue.clear();

        // When ampdu_rx_hw == false, gap ageing still advances SW reorder without calling hw_ba_rx_setup_vif.
        ap.core.cfg.ampdu_rx_hw = false;
        let qos2_len = {
            let mut w = BufWriter::new(&mut qos_buf);
            MacHeader::data_3addr(Some(0), true, false, ap_mac, sta_mac, ap_mac, 18)
                .write(&mut w)
                .unwrap();
            (LlcSnap { ethertype: 0x0800 }).write(&mut w).unwrap();
            w.write_bytes(&[0x43; 8]).unwrap();
            w.len()
        };
        ap.on_rx_frame(&qos_buf[..qos2_len], &meta, RxCryptoStatus::None, 20_000, &mut io);
        ap.tick(36_000, &mut io);
        assert!(io.ba_rx_setups.is_empty());

        // 4) Failed A-MPDU TX status schedules and transmits Compressed BAR (0x84) at next_tx_seq = 8.
        io.tx_queue.clear();
        ap.on_tx_status(
            &TxOutcome {
                peer_mac: sta_mac,
                rate: PHY_RATE_MCS7_SGI,
                flags: sys::RS_TX_FLAG_AMPDU as u8,
                retry_count: 7,
                acked: false,
                tx_ctx: 0,
            },
            37_000,
        );
        ap.tick(37_100, &mut io);
        let bar_tx = io
            .tx_queue
            .iter()
            .find(|t| !t.payload.is_empty() && t.payload[0] == 0x84)
            .expect("failed A-MPDU TX must emit Compressed BAR (0x84)");
        let parsed_bar = ControlFrame::parse(&bar_tx.payload).unwrap();
        assert_eq!(parsed_bar.starting_seq_num(), 8);

        // 5) Pending BAR (0x84) MUST be held while client is PM=1 OR `q_ap` still holds
        //    queued frames for that client, then emitted once awake and drained.
        io.tx_queue.clear();
        ap.core.clients[0].ps_mode = true;
        ap.ampdu_tx.record_pending_bar(sta_mac, 0);
        ap.tick(38_000, &mut io);
        assert!(
            !io.tx_queue.iter().any(|t| !t.payload.is_empty() && t.payload[0] == 0x84),
            "must never transmit BAR to a sleeping PM=1 client"
        );

        ap.core.clients[0].ps_mode = false;
        io.queued_ra = Some(sta_mac);
        ap.tick(38_500, &mut io);
        assert!(
            !io.tx_queue.iter().any(|t| !t.payload.is_empty() && t.payload[0] == 0x84),
            "must never transmit BAR ahead of queued q_ap frames for the client"
        );

        io.queued_ra = None;
        ap.tick(39_000, &mut io);
        assert!(
            io.tx_queue.iter().any(|t| !t.payload.is_empty() && t.payload[0] == 0x84),
            "pending BAR must emit once client is awake and q_ap has drained"
        );

        // 6) `ps_drain_all_for_client` backpressure: when `ampdu_tx` fills its entire
        //    `TX_AMPDU_POOL_SIZE` pool while HW slots are busy, remaining frames stay in
        //    `ps_pool` WITHOUT burning `BA seq` or `CCMP PN`, and drain gap-free once HW unblocks.
        io.tx_queue.clear();
        ap.core.clients[0].ps_mode = true;
        let seq_before = ap.ba.next_tx_seq(&sta_mac, 0);
        let pn_before = ap.core.clients[0].tx_pn;
        let total_ps = crate::ampdu::TX_AMPDU_POOL_SIZE + 4;
        for n in 0..(total_ps as u8) {
            let mut eth = [0u8; 32];
            eth[0..6].copy_from_slice(&sta_mac);
            eth[6..12].copy_from_slice(&ap_mac);
            eth[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
            eth[14] = n;
            assert!(ap.on_tx_ethernet(&eth, 40_000 + (n as i64), &mut io));
        }
        assert_eq!(ap.core.ps_queued_count(0), total_ps);
        assert_eq!(ap.ba.next_tx_seq(&sta_mac, 0), seq_before);
        assert_eq!(ap.core.clients[0].tx_pn, pn_before);

        // Wake client while HW batch TX is busy (`fail_tx_ampdu_batch = true`):
        // `TX_AMPDU_POOL_SIZE` frames stage into `ampdu_tx`, while the remaining 4
        // stay in `ps_pool` with ZERO extra `seq` or `tx_pn` burned!
        io.fail_tx_ampdu_batch = true;
        ap.core.clients[0].ps_mode = false;
        ap.core.ps_drain_all_for_client(
            0,
            41_000,
            &mut io,
            &mut ap.rates,
            &mut ap.ba,
            &mut ap.ampdu_tx,
        );
        assert_eq!(
            ap.ampdu_tx.queued_count(&sta_mac, 0),
            crate::ampdu::TX_AMPDU_POOL_SIZE
        );
        assert_eq!(ap.core.ps_queued_count(0), 4);
        assert_eq!(
            ap.ba.next_tx_seq(&sta_mac, 0),
            (seq_before + (crate::ampdu::TX_AMPDU_POOL_SIZE as u16)) & 0x0fff
        );

        // Once HW batch TX unblocks, flushing and ticking drains the remaining 4
        // with contiguous sequence numbers `seq_before..seq_before + total_ps`!
        io.fail_tx_ampdu_batch = false;
        let _ = ap.ampdu_tx.flush_queue(&sta_mac, 0, &mut io);
        ap.tick(42_000, &mut io);
        let _ = ap.ampdu_tx.flush_queue(&sta_mac, 0, &mut io);
        assert_eq!(ap.core.ps_queued_count(0), 0);
        assert_eq!(
            ap.ba.next_tx_seq(&sta_mac, 0),
            (seq_before + (total_ps as u16)) & 0x0fff
        );
        let data_seqs: std::vec::Vec<u16> = io
            .tx_queue
            .iter()
            .filter(|t| t.payload.len() >= 24 && (t.payload[0] & 0x0c) == 0x08)
            .map(|t| u16::from_le_bytes([t.payload[22], t.payload[23]]) >> 4)
            .collect();
        let expected_seqs: std::vec::Vec<u16> =
            (0..(total_ps as u16)).map(|k| (seq_before + k) & 0x0fff).collect();
        assert_eq!(data_seqs, expected_seqs);

        // 7) Awake client burst overflow (`TX_AMPDU_POOL_SIZE` + 8 frames while HW batch TX is busy):
        //    frames `0..TX_AMPDU_POOL_SIZE` fill `ampdu_tx` (`32/32`), frames `32..40` spill into
        //    `ps_pool` (NOT tail-dropped, zero extra `BA seq` or `CCMP PN` burned), and once HW
        //    unblocks all 40 frames transmit in strict contiguous FIFO order!
        io.tx_queue.clear();
        ap.core.cfg.auth_mode = AuthMode::Wpa2Psk;
        ap.core.clients[0].hw_key_slot = Some(4);
        assert!(!ap.core.clients[0].ps_mode);
        let awake_seq0 = ap.ba.next_tx_seq(&sta_mac, 0);
        let awake_pn0 = ap.core.clients[0].tx_pn;
        let awake_burst = crate::ampdu::TX_AMPDU_POOL_SIZE + 8;
        io.fail_tx_ampdu_batch = true;
        for n in 0..(awake_burst as u8) {
            let mut eth = [0u8; 32];
            eth[0..6].copy_from_slice(&sta_mac);
            eth[6..12].copy_from_slice(&ap_mac);
            eth[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
            eth[14] = 100 + n;
            assert!(
                ap.on_tx_ethernet(&eth, 50_000 + (n as i64), &mut io),
                "awake overflow frame {n} must spill into ps_pool instead of tail-dropping"
            );
        }
        assert_eq!(
            ap.ampdu_tx.queued_count(&sta_mac, 0),
            crate::ampdu::TX_AMPDU_POOL_SIZE
        );
        assert_eq!(ap.core.ps_queued_count(0), 8);
        assert_eq!(
            ap.ba.next_tx_seq(&sta_mac, 0),
            (awake_seq0 + (crate::ampdu::TX_AMPDU_POOL_SIZE as u16)) & 0x0fff
        );
        assert_eq!(
            ap.core.clients[0].tx_pn,
            awake_pn0 + (crate::ampdu::TX_AMPDU_POOL_SIZE as u64)
        );

        io.fail_tx_ampdu_batch = false;
        let _ = ap.ampdu_tx.flush_queue(&sta_mac, 0, &mut io);
        ap.core.drain_awake_ps_clients(
            51_000,
            &mut io,
            &mut ap.rates,
            &mut ap.ba,
            &mut ap.ampdu_tx,
        );
        assert_eq!(ap.ampdu_tx.queued_count(&sta_mac, 0), 0);
        assert_eq!(ap.core.ps_queued_count(0), 0);
        let awake_seqs: std::vec::Vec<u16> = io
            .tx_queue
            .iter()
            .filter(|t| t.payload.len() >= 24 && (t.payload[0] & 0x0c) == 0x08)
            .map(|t| u16::from_le_bytes([t.payload[22], t.payload[23]]) >> 4)
            .collect();
        let expected_awake_seqs: std::vec::Vec<u16> =
            (0..(awake_burst as u16)).map(|k| (awake_seq0 + k) & 0x0fff).collect();
        assert_eq!(awake_seqs, expected_awake_seqs);
    }

    trait SliceTakeExt {
        fn pipe_slice<'a>(self, buf: &'a [u8]) -> &'a [u8];
    }
    impl SliceTakeExt for usize {
        fn pipe_slice<'a>(self, buf: &'a [u8]) -> &'a [u8] {
            &buf[..self]
        }
    }
}
