//! IEEE 802.11s 3/4-address forwarding, HW CCMP-128 offload/fallback, and PXU/PXUC proxy engine (Milestone M4a).
//!
//! Pure `#![no_std]`, zero heap allocation, ported and completed from `components/openmac_mesh/`.

#![allow(dead_code)]

use crate::ampdu::{BaSessionTable, TxAmpduCollector};
use crate::crypto::{ccmp_decrypt_frame, ccmp_encrypt_frame, next_ccmp_pn};
use crate::ffi;
use crate::frame::{
    ccmp_parse_hdr, write_hw_ccmp_tx_frame, BufReader, BufWriter, LlcSnap, MacHeader,
    MeshActionFrame, MeshControl, PxuIe, PxucIe, ACTION_CAT_MESH, ACTION_MESH_PROXY_UPDATE,
    ACTION_MESH_PROXY_UPDATE_CONFIRM, CCMP_HDR_LEN, CCMP_MIC_LEN, ETHERTYPE_PAE, FC_STYPE_ACTION,
    FC_STYPE_DATA, FC_STYPE_QOS_DATA, MESH_CTRL_AE_1ADDR, MESH_CTRL_AE_2ADDR, MESH_CTRL_AE_NONE,
    PXU_FLAG_DELETE, PXU_MAX_ADDRS, QOS_AMSDU_PRESENT, QOS_MESH_CTRL_PRESENT, QOS_TID_MASK,
};
use crate::mesh_hwmp::{MeshHwmp, PendingPacket};
use crate::mesh_peering::{MeshPeering, MpmState};
use crate::rate::{bcast_rate, mgmt_rate, PeerRateTable};
use crate::types::{
    KeyCipher, MacAddr, MacBackendIo, RxCryptoStatus, TxFrameRequest, BROADCAST_MAC,
    RS_CRYPTO_KEY_SLOT_NONE_U8, ZERO_MAC,
};

pub const MESH_FWD_MAX_PROXY_ENTRIES: usize = 32;
pub const MESH_FWD_MAX_LOCAL_PROXIES: usize = 16;
pub const MESH_FWD_RMC_CACHE_SIZE: usize = 64;
pub const MESH_FWD_DEFAULT_TTL: u8 = 31;
pub const MESH_FWD_PROXY_TIMEOUT_US: i64 = 300_000_000;
const MESH_FWD_PROXY_GUARD_US: i64 = 5_000_000;
pub const MESH_FWD_MAX_PAYLOAD_LEN: usize = 1520;
pub const HW_CRYPTO_SLOTS: usize = 16;
const PN_WINDOW_PEER_SLOTS: usize = 16;
const PN_WINDOW_TIDS: usize = 8;
const MESH_UNICAST_DATA_TX_RETRIES: u8 = 10;
const MESH_RX_PLAIN_BUF_LEN: usize = 3904;
const FRAGATTACKS_RFC1042_DA: MacAddr = [0xaa, 0xaa, 0x03, 0x00, 0x00, 0x00];
#[cfg(all(
    openmac_target_esp32s3,
    any(target_arch = "xtensa", target_os = "none")
))]
pub const MESH_TX_BACKLOG_SLOTS: usize = 64;
#[cfg(all(
    openmac_target_esp32s3,
    not(any(target_arch = "xtensa", target_os = "none"))
))]
pub const MESH_TX_BACKLOG_SLOTS: usize = 16;
#[cfg(not(openmac_target_esp32s3))]
pub const MESH_TX_BACKLOG_SLOTS: usize = 4;
const MESH_TX_BACKLOG_DRAIN_LIMIT: usize = 32;

/// Unsequenced, unencrypted Mesh TX overflow slot (Drop-free, zero-init valid).
///
/// Absorbs unicast Mesh TX bursts when `TxAmpduCollector` is temporarily full
/// (`prepare_for_submit == false`) without burning 802.11 sequence numbers or
/// CCMP packet numbers and without unpacking 8-subframe A-MPDUs into `q_mesh`.
#[derive(Clone, Copy)]
struct MeshTxBacklogSlot {
    in_use: bool,
    ra: MacAddr,
    da: MacAddr,
    sa: MacAddr,
    ctrl: MeshControl,
    ethertype: u16,
    len: u16,
    data: [u8; MESH_FWD_MAX_PAYLOAD_LEN],
}

impl MeshTxBacklogSlot {
    const fn empty() -> Self {
        Self {
            in_use: false,
            ra: ZERO_MAC,
            da: ZERO_MAC,
            sa: ZERO_MAC,
            ctrl: MeshControl {
                flags: 0,
                ttl: 0,
                seqno: 0,
                ae_mode: 0,
                addr5: ZERO_MAC,
                addr6: ZERO_MAC,
            },
            ethertype: 0,
            len: 0,
            data: [0u8; MESH_FWD_MAX_PAYLOAD_LEN],
        }
    }
}

/// 64-PN sliding replay window for CCMP-128 RX.
///
/// Accepts strictly newer PNs as well as out-of-order PNs within 64 packets of
/// `max_pn` that have not yet been accepted, preventing false replay/decrypt
/// errors under 802.11n A-MPDU / BlockAck reordering. `bitmap == 0` encodes an
/// uninitialised window (committing any PN sets bit 0).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PnReplayWindow {
    max_pn: u64,
    bitmap: u64,
}

impl PnReplayWindow {
    const fn empty() -> Self {
        Self {
            max_pn: 0,
            bitmap: 0,
        }
    }

    fn sync_from_counter(&mut self, last_pn: Option<u64>) {
        match last_pn {
            None => *self = Self::empty(),
            Some(pn) if self.bitmap == 0 => {
                self.max_pn = pn;
                self.bitmap = 1;
            }
            _ => {}
        }
    }

    fn check(&self, pn: u64) -> bool {
        if self.bitmap == 0 {
            return true;
        }
        if pn > self.max_pn {
            return true;
        }
        let diff = self.max_pn - pn;
        if diff >= 64 {
            return false;
        }
        (self.bitmap & (1u64 << diff)) == 0
    }

    fn commit(&mut self, pn: u64) {
        if self.bitmap == 0 {
            self.max_pn = pn;
            self.bitmap = 1;
            return;
        }
        if pn > self.max_pn {
            let shift = pn - self.max_pn;
            self.bitmap = if shift >= 64 {
                1
            } else {
                (self.bitmap << shift) | 1
            };
            self.max_pn = pn;
        } else {
            let diff = self.max_pn - pn;
            if diff < 64 {
                self.bitmap |= 1u64 << diff;
            }
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct PeerPnWindows {
    in_use: bool,
    mac: MacAddr,
    uc: [PnReplayWindow; PN_WINDOW_TIDS],
    mc: [PnReplayWindow; PN_WINDOW_TIDS],
}

impl PeerPnWindows {
    const fn empty() -> Self {
        Self {
            in_use: false,
            mac: ZERO_MAC,
            uc: [PnReplayWindow::empty(); PN_WINDOW_TIDS],
            mc: [PnReplayWindow::empty(); PN_WINDOW_TIDS],
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MeshProxyEntry {
    pub in_use: bool,
    pub ext_mac: MacAddr,
    pub mesh_addr: MacAddr,
    pub last_seen_us: i64,
}

impl MeshProxyEntry {
    const fn empty() -> Self {
        Self {
            in_use: false,
            ext_mac: ZERO_MAC,
            mesh_addr: ZERO_MAC,
            last_seen_us: 0,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct LocalProxyEntry {
    in_use: bool,
    ext_mac: MacAddr,
    last_seen_us: i64,
}

impl LocalProxyEntry {
    const fn empty() -> Self {
        Self {
            in_use: false,
            ext_mac: ZERO_MAC,
            last_seen_us: 0,
        }
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct RmcEntry {
    valid: bool,
    orig_addr: MacAddr,
    seqno: u32,
}

impl RmcEntry {
    const fn empty() -> Self {
        Self {
            valid: false,
            orig_addr: ZERO_MAC,
            seqno: 0,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MeshFwdStats {
    pub tx_unicast: u32,
    pub tx_multicast: u32,
    pub tx_queued: u32,
    pub tx_dropped_no_peer: u32,
    pub rx_delivered: u32,
    pub rx_decrypt_errors: u32,
    pub rx_hw_ok: u32,
    pub rx_sw_fallback: u32,
    pub rx_dup_dropped: u32,
    pub rx_ttl_dropped: u32,
    pub tx_hw_encrypted: u32,
    pub tx_sw_fallback: u32,
    pub fwd_tx: u32,
    pub fwd_ttl_dropped: u32,
    pub fwd_no_path: u32,
    pub pxu_tx: u32,
    pub pxu_rx: u32,
    pub pxuc_tx: u32,
    pub pxuc_rx: u32,
    pub proxy_expired: u32,
    pub proxy_purged: u32,
}

#[inline]
fn is_mcast_mac(mac: &MacAddr) -> bool {
    (mac[0] & 0x01) != 0
}

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HwKeySlot {
    Empty,
    Pairwise(MacAddr),
    OwnMgtk,
    PeerMgtk(MacAddr),
}

pub struct MeshFwd {
    own_mesh_seqno: u32,
    pxu_seqno: u8,
    pub use_hw_crypto_for_mesh_data: bool,
    hw_key_slots: [HwKeySlot; HW_CRYPTO_SLOTS],
    pn_windows: [PeerPnWindows; PN_WINDOW_PEER_SLOTS],
    proxy_table: [MeshProxyEntry; MESH_FWD_MAX_PROXY_ENTRIES],
    local_proxies: [LocalProxyEntry; MESH_FWD_MAX_LOCAL_PROXIES],
    rmc: [RmcEntry; MESH_FWD_RMC_CACHE_SIZE],
    rmc_head: usize,
    tx_backlog: [MeshTxBacklogSlot; MESH_TX_BACKLOG_SLOTS],
    tx_backlog_head: usize,
    tx_backlog_len: usize,
    rx_plain_buf: [u8; MESH_RX_PLAIN_BUF_LEN],
    pub stats: MeshFwdStats,
}

impl MeshFwd {
    pub const fn empty() -> Self {
        const EMPTY_PROXY: MeshProxyEntry = MeshProxyEntry::empty();
        const EMPTY_LOCAL: LocalProxyEntry = LocalProxyEntry::empty();
        const EMPTY_RMC: RmcEntry = RmcEntry::empty();
        const EMPTY_PN_WIN: PeerPnWindows = PeerPnWindows::empty();
        const EMPTY_BACKLOG: MeshTxBacklogSlot = MeshTxBacklogSlot::empty();
        Self {
            own_mesh_seqno: 0,
            pxu_seqno: 0,
            use_hw_crypto_for_mesh_data: false,
            hw_key_slots: [HwKeySlot::Empty; HW_CRYPTO_SLOTS],
            pn_windows: [EMPTY_PN_WIN; PN_WINDOW_PEER_SLOTS],
            proxy_table: [EMPTY_PROXY; MESH_FWD_MAX_PROXY_ENTRIES],
            local_proxies: [EMPTY_LOCAL; MESH_FWD_MAX_LOCAL_PROXIES],
            rmc: [EMPTY_RMC; MESH_FWD_RMC_CACHE_SIZE],
            rmc_head: 0,
            tx_backlog: [EMPTY_BACKLOG; MESH_TX_BACKLOG_SLOTS],
            tx_backlog_head: 0,
            tx_backlog_len: 0,
            rx_plain_buf: [0u8; MESH_RX_PLAIN_BUF_LEN],
            stats: MeshFwdStats {
                tx_unicast: 0,
                tx_multicast: 0,
                tx_queued: 0,
                tx_dropped_no_peer: 0,
                rx_delivered: 0,
                rx_decrypt_errors: 0,
                rx_hw_ok: 0,
                rx_sw_fallback: 0,
                rx_dup_dropped: 0,
                rx_ttl_dropped: 0,
                tx_hw_encrypted: 0,
                tx_sw_fallback: 0,
                fwd_tx: 0,
                fwd_ttl_dropped: 0,
                fwd_no_path: 0,
                pxu_tx: 0,
                pxu_rx: 0,
                pxuc_tx: 0,
                pxuc_rx: 0,
                proxy_expired: 0,
                proxy_purged: 0,
            },
        }
    }

    pub fn init(&mut self, use_hw_crypto_for_mesh_data: bool) {
        // Reset fields in-place so `rust_mac_task` never constructs a multi-KiB
        // `MeshFwd` temporary on its stack.
        self.own_mesh_seqno = 0;
        self.pxu_seqno = 0;
        self.use_hw_crypto_for_mesh_data = use_hw_crypto_for_mesh_data;
        self.hw_key_slots.fill(HwKeySlot::Empty);
        for s in &mut self.pn_windows {
            *s = PeerPnWindows::empty();
        }
        for e in &mut self.proxy_table {
            *e = MeshProxyEntry::empty();
        }
        for e in &mut self.local_proxies {
            *e = LocalProxyEntry::empty();
        }
        for e in &mut self.rmc {
            *e = RmcEntry::empty();
        }
        self.rmc_head = 0;
        for b in &mut self.tx_backlog {
            b.in_use = false;
            b.len = 0;
        }
        self.tx_backlog_head = 0;
        self.tx_backlog_len = 0;
        self.stats = MeshFwdStats::default();
    }

    #[inline]
    pub fn has_tx_backlog(&self) -> bool {
        self.tx_backlog_len > 0
    }

    #[inline]
    pub fn tx_backlog_count(&self) -> usize {
        self.tx_backlog_len
    }

    fn has_tx_backlog_for_ra(&self, ra: &MacAddr) -> bool {
        let mut off = 0usize;
        while off < self.tx_backlog_len {
            let idx = (self.tx_backlog_head + off) % MESH_TX_BACKLOG_SLOTS;
            if self.tx_backlog[idx].in_use && self.tx_backlog[idx].ra == *ra {
                return true;
            }
            off += 1;
        }
        false
    }

    fn trim_tx_backlog(&mut self) {
        while self.tx_backlog_len > 0 && !self.tx_backlog[self.tx_backlog_head].in_use {
            self.tx_backlog_head = (self.tx_backlog_head + 1) % MESH_TX_BACKLOG_SLOTS;
            self.tx_backlog_len -= 1;
        }
        while self.tx_backlog_len > 0 {
            let tail_prev =
                (self.tx_backlog_head + self.tx_backlog_len - 1) % MESH_TX_BACKLOG_SLOTS;
            if !self.tx_backlog[tail_prev].in_use {
                self.tx_backlog_len -= 1;
            } else {
                break;
            }
        }
        if self.tx_backlog_len == 0 {
            self.tx_backlog_head = 0;
        }
    }

    fn compact_tx_backlog(&mut self) {
        self.trim_tx_backlog();
        if self.tx_backlog_len == 0 {
            return;
        }
        let mut write_off = 0usize;
        let mut read_off = 0usize;
        while read_off < self.tx_backlog_len {
            let r_idx = (self.tx_backlog_head + read_off) % MESH_TX_BACKLOG_SLOTS;
            if self.tx_backlog[r_idx].in_use {
                if write_off != read_off {
                    let w_idx = (self.tx_backlog_head + write_off) % MESH_TX_BACKLOG_SLOTS;
                    self.tx_backlog[w_idx] = self.tx_backlog[r_idx];
                    self.tx_backlog[r_idx].in_use = false;
                    self.tx_backlog[r_idx].len = 0;
                }
                write_off += 1;
            }
            read_off += 1;
        }
        self.tx_backlog_len = write_off;
    }

    fn enqueue_tx_backlog(
        &mut self,
        ra: MacAddr,
        da: MacAddr,
        sa: MacAddr,
        ctrl: &MeshControl,
        ethertype: u16,
        payload: &[u8],
    ) -> bool {
        if payload.len() > MESH_FWD_MAX_PAYLOAD_LEN {
            return false;
        }
        self.trim_tx_backlog();
        if self.tx_backlog_len >= MESH_TX_BACKLOG_SLOTS {
            self.compact_tx_backlog();
        }
        if self.tx_backlog_len >= MESH_TX_BACKLOG_SLOTS {
            return false;
        }
        let tail = (self.tx_backlog_head + self.tx_backlog_len) % MESH_TX_BACKLOG_SLOTS;
        let slot = &mut self.tx_backlog[tail];
        slot.in_use = true;
        slot.ra = ra;
        slot.da = da;
        slot.sa = sa;
        slot.ctrl = *ctrl;
        slot.ethertype = ethertype;
        slot.len = payload.len() as u16;
        slot.data[..payload.len()].copy_from_slice(payload);
        self.tx_backlog_len += 1;
        true
    }

    fn purge_tx_backlog_for_peer(&mut self, peer_mac: &MacAddr) {
        let mut off = 0usize;
        while off < self.tx_backlog_len {
            let idx = (self.tx_backlog_head + off) % MESH_TX_BACKLOG_SLOTS;
            if self.tx_backlog[idx].in_use && self.tx_backlog[idx].ra == *peer_mac {
                self.tx_backlog[idx].in_use = false;
                self.tx_backlog[idx].len = 0;
            }
            off += 1;
        }
        self.trim_tx_backlog();
    }

    /// Drains buffered unsequenced Mesh TX frames into `TxAmpduCollector` once
    /// hardware TX slots / pool capacity free up, preserving strict FIFO order.
    pub fn drain_tx_backlog<IO: MacBackendIo>(
        &mut self,
        peering: &mut MeshPeering,
        rates: &mut PeerRateTable,
        ba: &mut BaSessionTable,
        ampdu_tx: &mut TxAmpduCollector,
        now_us: i64,
        io: &mut IO,
    ) -> usize {
        if self.tx_backlog_len == 0 {
            return 0;
        }
        let mut sent = 0usize;
        let mut last_ra: Option<MacAddr> = None;
        while sent < MESH_TX_BACKLOG_DRAIN_LIMIT {
            self.trim_tx_backlog();
            if self.tx_backlog_len == 0 {
                break;
            }
            let idx = self.tx_backlog_head;
            if !self.tx_backlog[idx].in_use {
                self.trim_tx_backlog();
                continue;
            }
            let ra = self.tx_backlog[idx].ra;
            if !peering.is_estab(&ra) {
                self.tx_backlog[idx].in_use = false;
                self.tx_backlog[idx].len = 0;
                self.trim_tx_backlog();
                continue;
            }
            let da = self.tx_backlog[idx].da;
            let sa = self.tx_backlog[idx].sa;
            let ctrl = self.tx_backlog[idx].ctrl;
            let ethertype = self.tx_backlog[idx].ethertype;
            let plen = (self.tx_backlog[idx].len as usize).min(MESH_FWD_MAX_PAYLOAD_LEN);
            let mut payload_copy = [0u8; MESH_FWD_MAX_PAYLOAD_LEN];
            payload_copy[..plen].copy_from_slice(&self.tx_backlog[idx].data[..plen]);

            if self.build_and_emit_mesh_data_inner(
                peering,
                rates,
                Some(ba),
                ampdu_tx,
                ra,
                da,
                sa,
                &ctrl,
                ethertype,
                &payload_copy[..plen],
                now_us,
                io,
                true,
            ) {
                self.tx_backlog[idx].in_use = false;
                self.tx_backlog[idx].len = 0;
                self.trim_tx_backlog();
                last_ra = Some(ra);
                sent += 1;
            } else {
                break;
            }
        }
        if let Some(ra) = last_ra {
            let _ = ampdu_tx.flush_queue_no_retry(&ra, 0, io);
        }
        sent
    }

    fn rmc_check_and_insert(&mut self, orig_addr: &MacAddr, seqno: u32) -> bool {
        for e in &self.rmc {
            if e.valid && e.seqno == seqno && e.orig_addr == *orig_addr {
                return true;
            }
        }
        self.rmc[self.rmc_head] = RmcEntry {
            valid: true,
            orig_addr: *orig_addr,
            seqno,
        };
        self.rmc_head = (self.rmc_head + 1) % MESH_FWD_RMC_CACHE_SIZE;
        false
    }

    pub fn hw_slot_for_peer(&self, peer_mac: &MacAddr) -> Option<u8> {
        self.hw_key_slots
            .iter()
            .position(|s| *s == HwKeySlot::Pairwise(*peer_mac))
            .map(|i| i as u8)
    }

    pub fn hw_slot_for_own_mgtk(&self) -> Option<u8> {
        self.hw_key_slots
            .iter()
            .position(|s| *s == HwKeySlot::OwnMgtk)
            .map(|i| i as u8)
    }

    pub fn hw_slot_for_peer_mgtk(&self, peer_mac: &MacAddr) -> Option<u8> {
        self.hw_key_slots
            .iter()
            .position(|s| *s == HwKeySlot::PeerMgtk(*peer_mac))
            .map(|i| i as u8)
    }

    pub fn hw_slots_used(&self) -> usize {
        self.hw_key_slots
            .iter()
            .filter(|s| **s != HwKeySlot::Empty)
            .count()
    }

    fn install_or_refresh_slot<IO: MacBackendIo>(
        &mut self,
        target: HwKeySlot,
        mac: &MacAddr,
        key: &[u8; 16],
        is_pairwise: bool,
        io: &mut IO,
    ) -> Option<u8> {
        if let Some(existing) = self.hw_key_slots.iter().position(|s| *s == target) {
            if io.hw_crypto_set_key(existing as u8, mac, KeyCipher::Ccmp128, key, is_pairwise) {
                return Some(existing as u8);
            }
            io.hw_crypto_clear_key(existing as u8);
            self.hw_key_slots[existing] = HwKeySlot::Empty;
            return None;
        }
        let free = self
            .hw_key_slots
            .iter()
            .position(|s| *s == HwKeySlot::Empty)?;
        if io.hw_crypto_set_key(free as u8, mac, KeyCipher::Ccmp128, key, is_pairwise) {
            self.hw_key_slots[free] = target;
            Some(free as u8)
        } else {
            None
        }
    }

    /// Allocates hardware CCMP-128 key slots (`0..HW_CRYPTO_SLOTS`) when a peer reaches `ESTAB`.
    /// Prioritises pairwise MTK (PTK), then own MGTK and peer MGTK (GTK) when
    /// `use_hw_crypto_for_mesh_data` is enabled. Falls back transparently to software
    /// CCMP-128 if slots are exhausted, disabled, or rejected by the backend.
    fn rmc_purge_orig(&mut self, orig_addr: &MacAddr) {
        for e in &mut self.rmc {
            if e.valid && e.orig_addr == *orig_addr {
                *e = RmcEntry::empty();
            }
        }
    }

    fn reset_peer_pn_windows(&mut self, peer_mac: &MacAddr) {
        for slot in &mut self.pn_windows {
            if slot.in_use && slot.mac == *peer_mac {
                *slot = PeerPnWindows::empty();
            }
        }
    }

    fn pn_window_mut(
        &mut self,
        peer_mac: &MacAddr,
        is_mcast: bool,
        tid: u8,
    ) -> Option<&mut PnReplayWindow> {
        let tid_idx = tid as usize;
        if tid_idx >= PN_WINDOW_TIDS {
            return None;
        }
        let mut free_idx: Option<usize> = None;
        for (i, slot) in self.pn_windows.iter().enumerate() {
            if slot.in_use {
                if slot.mac == *peer_mac {
                    let s = &mut self.pn_windows[i];
                    return Some(if is_mcast {
                        &mut s.mc[tid_idx]
                    } else {
                        &mut s.uc[tid_idx]
                    });
                }
            } else if free_idx.is_none() {
                free_idx = Some(i);
            }
        }
        let idx = free_idx?;
        self.pn_windows[idx] = PeerPnWindows::empty();
        self.pn_windows[idx].in_use = true;
        self.pn_windows[idx].mac = *peer_mac;
        Some(if is_mcast {
            &mut self.pn_windows[idx].mc[tid_idx]
        } else {
            &mut self.pn_windows[idx].uc[tid_idx]
        })
    }

    pub fn on_peer_estab<IO: MacBackendIo>(
        &mut self,
        peering: &MeshPeering,
        peer_mac: &MacAddr,
        hw_crypto_enabled: bool,
        io: &mut IO,
    ) {
        self.reset_peer_pn_windows(peer_mac);
        self.rmc_purge_orig(peer_mac);
        if !hw_crypto_enabled || !peering.cfg.sae_enabled {
            return;
        }
        let Some(peer) = peering.find_peer(peer_mac) else {
            return;
        };
        if peer.has_mtk {
            let _ = self.install_or_refresh_slot(
                HwKeySlot::Pairwise(*peer_mac),
                peer_mac,
                peer.mtk.as_bytes(),
                true,
                io,
            );
        }
        if self.use_hw_crypto_for_mesh_data {
            let _ = self.install_or_refresh_slot(
                HwKeySlot::OwnMgtk,
                &peering.cfg.own_mac,
                peering.own_mgtk.as_bytes(),
                false,
                io,
            );
            if peer.has_peer_mgtk {
                let _ = self.install_or_refresh_slot(
                    HwKeySlot::PeerMgtk(*peer_mac),
                    peer_mac,
                    peer.peer_mgtk.as_bytes(),
                    false,
                    io,
                );
            }
        }
    }

    /// Releases hardware crypto slots (pairwise MTK and peer MGTK) and purges remote proxy entries on peer loss.
    pub fn on_peer_lost<IO: MacBackendIo>(&mut self, peer_mac: &MacAddr, io: &mut IO) {
        self.reset_peer_pn_windows(peer_mac);
        self.rmc_purge_orig(peer_mac);
        self.purge_tx_backlog_for_peer(peer_mac);
        for (idx, slot) in self.hw_key_slots.iter_mut().enumerate() {
            if *slot == HwKeySlot::Pairwise(*peer_mac) || *slot == HwKeySlot::PeerMgtk(*peer_mac) {
                io.hw_crypto_clear_key(idx as u8);
                *slot = HwKeySlot::Empty;
            }
        }
        self.proxy_purge_mesh_addr(peer_mac);
    }

    /// Releases the shared local MGTK hardware key slot (for example when no peers remain).
    pub fn clear_own_mgtk_hw_key<IO: MacBackendIo>(&mut self, io: &mut IO) {
        for (idx, slot) in self.hw_key_slots.iter_mut().enumerate() {
            if *slot == HwKeySlot::OwnMgtk {
                io.hw_crypto_clear_key(idx as u8);
                *slot = HwKeySlot::Empty;
            }
        }
    }

    /// Releases all allocated hardware crypto key slots.
    pub fn clear_all_hw_keys<IO: MacBackendIo>(&mut self, io: &mut IO) {
        for (idx, slot) in self.hw_key_slots.iter_mut().enumerate() {
            if *slot != HwKeySlot::Empty {
                io.hw_crypto_clear_key(idx as u8);
                *slot = HwKeySlot::Empty;
            }
        }
    }

    /// Toggles hardware crypto offload for mesh data frames at runtime.
    ///
    /// When transitioning from `true` to `false`, all allocated hardware key
    /// slots are cleared via [`Self::clear_all_hw_keys`] so no stale keys remain
    /// programmed in hardware.
    pub fn set_hw_crypto_for_mesh_data<IO: MacBackendIo>(&mut self, enabled: bool, io: &mut IO) {
        let was_enabled = self.use_hw_crypto_for_mesh_data;
        self.use_hw_crypto_for_mesh_data = enabled;
        if was_enabled && !enabled {
            self.clear_all_hw_keys(io);
        }
    }

    pub fn proxy_set(&mut self, ext_mac: &MacAddr, mesh_addr: &MacAddr, now_us: i64) -> bool {
        if *ext_mac == ZERO_MAC || is_mcast_mac(ext_mac) {
            return false;
        }
        let mut free_idx: Option<usize> = None;
        let mut oldest_idx = 0usize;
        let mut oldest_ts = i64::MAX;

        for (i, e) in self.proxy_table.iter_mut().enumerate() {
            if e.in_use {
                if e.ext_mac == *ext_mac {
                    e.mesh_addr = *mesh_addr;
                    e.last_seen_us = now_us;
                    return true;
                }
                if e.last_seen_us < oldest_ts {
                    oldest_ts = e.last_seen_us;
                    oldest_idx = i;
                }
            } else if free_idx.is_none() {
                free_idx = Some(i);
            }
        }

        let idx = free_idx.unwrap_or(oldest_idx);
        self.proxy_table[idx] = MeshProxyEntry {
            in_use: true,
            ext_mac: *ext_mac,
            mesh_addr: *mesh_addr,
            last_seen_us: now_us,
        };
        true
    }

    #[inline]
    fn effective_mesh_metric(
        peering: &MeshPeering,
        hwmp: Option<&MeshHwmp>,
        mesh_addr: &MacAddr,
        now_us: i64,
    ) -> Option<u32> {
        if let Some(p) = peering
            .find_peer(mesh_addr)
            .filter(|p| p.mpm_state == MpmState::Estab)
        {
            return Some(if p.airtime_metric > 0 {
                p.airtime_metric
            } else {
                200
            });
        }
        if let Some(h) = hwmp {
            if let Some(path) = h.lookup(peering, mesh_addr, now_us) {
                return Some(path.metric.max(1));
            }
        }
        None
    }

    /// Metric-guarded proxy table update for multi-gate deployments: prevents a
    /// delayed broadcast or PXU from a weaker mesh gate overwriting an active
    /// (`< 5 s`) proxy binding unless the previous gate lost `ESTAB`/path validity
    /// or the new gate has a strictly lower (better) airtime metric.
    pub fn proxy_set_guarded(
        &mut self,
        peering: &MeshPeering,
        hwmp: Option<&MeshHwmp>,
        ext_mac: &MacAddr,
        mesh_addr: &MacAddr,
        now_us: i64,
    ) -> bool {
        if *ext_mac == ZERO_MAC || is_mcast_mac(ext_mac) {
            return false;
        }
        for e in &self.proxy_table {
            if e.in_use && e.ext_mac == *ext_mac {
                if e.mesh_addr != *mesh_addr
                    && now_us.saturating_sub(e.last_seen_us) < MESH_FWD_PROXY_GUARD_US
                {
                    if let Some(old_metric) =
                        Self::effective_mesh_metric(peering, hwmp, &e.mesh_addr, now_us)
                    {
                        let better = Self::effective_mesh_metric(peering, hwmp, mesh_addr, now_us)
                            .is_some_and(|new_metric| new_metric < old_metric);
                        if !better {
                            return false;
                        }
                    }
                }
                break;
            }
        }
        self.proxy_set(ext_mac, mesh_addr, now_us)
    }

    pub fn proxy_lookup(&self, ext_mac: &MacAddr, now_us: i64) -> Option<MacAddr> {
        for e in &self.proxy_table {
            if e.in_use && e.ext_mac == *ext_mac {
                if now_us.saturating_sub(e.last_seen_us) > MESH_FWD_PROXY_TIMEOUT_US {
                    return None;
                }
                return Some(e.mesh_addr);
            }
        }
        None
    }

    pub fn proxy_remove(&mut self, ext_mac: &MacAddr, mesh_addr: &MacAddr) -> bool {
        let mut removed = false;
        for e in &mut self.proxy_table {
            if e.in_use && e.ext_mac == *ext_mac && e.mesh_addr == *mesh_addr {
                *e = MeshProxyEntry::empty();
                removed = true;
            }
        }
        removed
    }

    pub fn proxy_purge_mesh_addr(&mut self, mesh_addr: &MacAddr) -> usize {
        let mut count = 0usize;
        for e in &mut self.proxy_table {
            if e.in_use && e.mesh_addr == *mesh_addr {
                *e = MeshProxyEntry::empty();
                count += 1;
                self.stats.proxy_purged = self.stats.proxy_purged.saturating_add(1);
            }
        }
        count
    }

    pub fn learn_local_proxy(&mut self, ext_mac: &MacAddr, now_us: i64) -> bool {
        if *ext_mac == ZERO_MAC || is_mcast_mac(ext_mac) {
            return false;
        }
        let mut free_idx: Option<usize> = None;
        let mut oldest_idx = 0usize;
        let mut oldest_ts = i64::MAX;
        for (i, e) in self.local_proxies.iter_mut().enumerate() {
            if e.in_use {
                if e.ext_mac == *ext_mac {
                    e.last_seen_us = now_us;
                    return false; // Already announced
                }
                if e.last_seen_us < oldest_ts {
                    oldest_ts = e.last_seen_us;
                    oldest_idx = i;
                }
            } else if free_idx.is_none() {
                free_idx = Some(i);
            }
        }
        let idx = free_idx.unwrap_or(oldest_idx);
        self.local_proxies[idx] = LocalProxyEntry {
            in_use: true,
            ext_mac: *ext_mac,
            last_seen_us: now_us,
        };
        true
    }

    fn send_mesh_action_frame<IO: MacBackendIo>(
        &self,
        peering: &mut MeshPeering,
        ra: MacAddr,
        plain: &[u8],
        io: &mut IO,
    ) -> bool {
        if plain.len() < 24 {
            return false;
        }
        let is_bcast = ra == BROADCAST_MAC;
        let rate_dec = if is_bcast { bcast_rate() } else { mgmt_rate() };
        let flags = if is_bcast {
            ffi::sys::RS_TX_FLAG_NO_ACK as u8
        } else {
            ffi::sys::RS_TX_FLAG_NONE as u8
        };

        if peering.cfg.sae_enabled {
            if is_bcast {
                let Some(pn) = next_ccmp_pn(&mut peering.own_mgtk_tx_pn) else {
                    return false;
                };
                let mut enc = [0u8; 512];
                let Ok(enc_len) = ccmp_encrypt_frame(
                    &peering.own_mgtk,
                    pn,
                    peering.own_mgtk_key_id,
                    &plain[..24],
                    &plain[24..],
                    &mut enc,
                ) else {
                    return false;
                };
                return io
                    .tx_80211(TxFrameRequest {
                        payload: &enc[..enc_len],
                        rate: rate_dec.phy_rate,
                        flags,
                        crypto_key_slot: RS_CRYPTO_KEY_SLOT_NONE_U8,
                        tid: 0,
                        tx_retries_limit: 7,
                        tx_ctx: 0,
                    })
                    .is_ok();
            }

            let Some(peer) = peering.find_peer_mut(&ra) else {
                return false;
            };
            if peer.mpm_state != MpmState::Estab || !peer.has_mtk {
                return false;
            }
            let Some(pn) = next_ccmp_pn(&mut peer.mgmt_tx_pn) else {
                return false;
            };
            let mut enc = [0u8; 512];
            let Ok(enc_len) =
                ccmp_encrypt_frame(&peer.mtk, pn, 0, &plain[..24], &plain[24..], &mut enc)
            else {
                return false;
            };
            return io
                .tx_80211(TxFrameRequest {
                    payload: &enc[..enc_len],
                    rate: rate_dec.phy_rate,
                    flags,
                    crypto_key_slot: RS_CRYPTO_KEY_SLOT_NONE_U8,
                    tid: 0,
                    tx_retries_limit: 7,
                    tx_ctx: 0,
                })
                .is_ok();
        }

        io.tx_80211(TxFrameRequest {
            payload: plain,
            rate: rate_dec.phy_rate,
            flags,
            crypto_key_slot: RS_CRYPTO_KEY_SLOT_NONE_U8,
            tid: 0,
            tx_retries_limit: 7,
            tx_ctx: 0,
        })
        .is_ok()
    }

    pub fn send_pxu<IO: MacBackendIo>(
        &mut self,
        peering: &mut MeshPeering,
        ext_mac: &MacAddr,
        delete: bool,
        io: &mut IO,
    ) -> bool {
        if peering.estab_count() == 0 {
            return false;
        }
        self.pxu_seqno = self.pxu_seqno.wrapping_add(1);
        let mut addrs = [ZERO_MAC; PXU_MAX_ADDRS];
        addrs[0] = *ext_mac;
        let pxu = PxuIe {
            flags: if delete { PXU_FLAG_DELETE } else { 0 },
            seqno: self.pxu_seqno,
            proxy_addr: peering.cfg.own_mac,
            num_proxied: 1,
            proxied_addrs: addrs,
        };

        let mut plain = [0u8; 128];
        let seq = peering.next_seq_num();
        let len = {
            let mut w = BufWriter::new(&mut plain);
            let hdr = MacHeader::mgmt(
                FC_STYPE_ACTION,
                BROADCAST_MAC,
                peering.cfg.own_mac,
                peering.cfg.own_mac,
                seq,
            );
            if hdr.write(&mut w).is_err()
                || w.write_u8(ACTION_CAT_MESH).is_err()
                || w.write_u8(ACTION_MESH_PROXY_UPDATE).is_err()
                || pxu.write(&mut w).is_err()
            {
                return false;
            }
            w.len()
        };
        if self.send_mesh_action_frame(peering, BROADCAST_MAC, &plain[..len], io) {
            self.stats.pxu_tx = self.stats.pxu_tx.saturating_add(1);
            true
        } else {
            false
        }
    }

    pub fn remove_local_proxy<IO: MacBackendIo>(
        &mut self,
        peering: &mut MeshPeering,
        ext_mac: &MacAddr,
        io: &mut IO,
    ) -> bool {
        let mut found = false;
        for e in &mut self.local_proxies {
            if e.in_use && e.ext_mac == *ext_mac {
                *e = LocalProxyEntry::empty();
                found = true;
            }
        }
        if found {
            self.send_pxu(peering, ext_mac, true, io);
        }
        found
    }

    fn send_pxuc<IO: MacBackendIo>(
        &mut self,
        peering: &mut MeshPeering,
        ra: MacAddr,
        pxuc: &PxucIe,
        io: &mut IO,
    ) -> bool {
        let mut plain = [0u8; 96];
        let seq = peering.next_seq_num();
        let len = {
            let mut w = BufWriter::new(&mut plain);
            let hdr = MacHeader::mgmt(
                FC_STYPE_ACTION,
                ra,
                peering.cfg.own_mac,
                peering.cfg.own_mac,
                seq,
            );
            if hdr.write(&mut w).is_err()
                || w.write_u8(ACTION_CAT_MESH).is_err()
                || w.write_u8(ACTION_MESH_PROXY_UPDATE_CONFIRM).is_err()
                || pxuc.write(&mut w).is_err()
            {
                return false;
            }
            w.len()
        };
        if self.send_mesh_action_frame(peering, ra, &plain[..len], io) {
            self.stats.pxuc_tx = self.stats.pxuc_tx.saturating_add(1);
            true
        } else {
            false
        }
    }

    pub fn rx_action_body<IO: MacBackendIo>(
        &mut self,
        peering: &mut MeshPeering,
        hdr: &MacHeader,
        body: &[u8],
        now_us: i64,
        io: &mut IO,
    ) {
        if !peering.is_estab(&hdr.addr2) {
            return;
        }
        let Ok(act) = MeshActionFrame::parse_body(body) else {
            return;
        };
        if act.action_code == ACTION_MESH_PROXY_UPDATE {
            let Some(ref pxu) = act.pxu else {
                return;
            };
            self.stats.pxu_rx = self.stats.pxu_rx.saturating_add(1);
            let count = (pxu.num_proxied as usize).min(PXU_MAX_ADDRS);
            let is_del = (pxu.flags & PXU_FLAG_DELETE) != 0;
            for i in 0..count {
                let addr = pxu.proxied_addrs[i];
                if is_del {
                    self.proxy_remove(&addr, &pxu.proxy_addr);
                } else if pxu.proxy_addr != peering.cfg.own_mac
                    && addr != peering.cfg.own_mac
                    && !peering.is_estab(&addr)
                {
                    self.proxy_set_guarded(peering, None, &addr, &pxu.proxy_addr, now_us);
                }
            }
            let pxuc = PxucIe {
                flags: pxu.flags,
                seqno: pxu.seqno,
                proxy_addr: pxu.proxy_addr,
            };
            self.send_pxuc(peering, hdr.addr2, &pxuc, io);
        } else if act.action_code == ACTION_MESH_PROXY_UPDATE_CONFIRM {
            if act.pxuc.is_some() {
                self.stats.pxuc_rx = self.stats.pxuc_rx.saturating_add(1);
            }
        }
    }

    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    fn build_and_emit_mesh_data<IO: MacBackendIo>(
        &mut self,
        peering: &mut MeshPeering,
        rates: &mut PeerRateTable,
        ba: Option<&mut BaSessionTable>,
        ampdu_tx: &mut TxAmpduCollector,
        ra: MacAddr,
        da: MacAddr,
        sa: MacAddr,
        ctrl: &MeshControl,
        ethertype: u16,
        payload: &[u8],
        now_us: i64,
        io: &mut IO,
    ) -> bool {
        self.build_and_emit_mesh_data_inner(
            peering, rates, ba, ampdu_tx, ra, da, sa, ctrl, ethertype, payload, now_us, io, false,
        )
    }

    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    fn build_and_emit_mesh_data_inner<IO: MacBackendIo>(
        &mut self,
        peering: &mut MeshPeering,
        rates: &mut PeerRateTable,
        mut ba: Option<&mut BaSessionTable>,
        ampdu_tx: &mut TxAmpduCollector,
        ra: MacAddr,
        da: MacAddr,
        sa: MacAddr,
        ctrl: &MeshControl,
        ethertype: u16,
        payload: &[u8],
        now_us: i64,
        io: &mut IO,
        from_backlog: bool,
    ) -> bool {
        if payload.len() > MESH_FWD_MAX_PAYLOAD_LEN {
            return false;
        }
        let is_mcast = is_mcast_mac(&ra);
        let tid: u8 = 0;

        // Preserve strict FIFO order when unsequenced overflow frames are already
        // queued for `ra` in `tx_backlog`: append at the tail first, then drain.
        if !is_mcast && !from_backlog && self.has_tx_backlog_for_ra(&ra) {
            if !self.enqueue_tx_backlog(ra, da, sa, ctrl, ethertype, payload) {
                return false;
            }
            if let Some(b) = ba.as_deref_mut() {
                let _ = self.drain_tx_backlog(peering, rates, b, ampdu_tx, now_us, io);
            }
            return true;
        }

        let mut plain_body = [0u8; 18 + 8 + MESH_FWD_MAX_PAYLOAD_LEN];
        let plain_len = {
            let mut pw = BufWriter::new(&mut plain_body);
            let llc = LlcSnap { ethertype };
            if ctrl.write(&mut pw).is_err()
                || llc.write(&mut pw).is_err()
                || pw.write_bytes(payload).is_err()
            {
                return false;
            }
            pw.len()
        };

        let mut tx_buf =
            [0u8; 32 + CCMP_HDR_LEN + 18 + 8 + MESH_FWD_MAX_PAYLOAD_LEN + CCMP_MIC_LEN];

        if is_mcast {
            let seq_num = match ba.as_deref_mut() {
                Some(b) => b.assign_mgmt_seq(),
                None => peering.next_seq_num(),
            };
            let mut hdr = MacHeader::data_3addr(
                Some(tid),
                false,
                true,
                da,
                peering.cfg.own_mac,
                sa,
                seq_num,
            );
            if let Some(ref mut q) = hdr.qos_ctrl {
                *q |= QOS_MESH_CTRL_PRESENT;
            }
            hdr.protected_frame = peering.cfg.sae_enabled;

            let mut hdr_buf = [0u8; 32];
            let hdr_len = {
                let mut hw = BufWriter::new(&mut hdr_buf);
                if hdr.write(&mut hw).is_err() {
                    return false;
                }
                hw.len()
            };

            let rate_dec = bcast_rate();
            let flags = ffi::sys::RS_TX_FLAG_NO_ACK as u8;
            if !peering.cfg.sae_enabled {
                tx_buf[..hdr_len].copy_from_slice(&hdr_buf[..hdr_len]);
                tx_buf[hdr_len..hdr_len + plain_len].copy_from_slice(&plain_body[..plain_len]);
                return io
                    .tx_80211(TxFrameRequest {
                        payload: &tx_buf[..hdr_len + plain_len],
                        rate: rate_dec.phy_rate,
                        flags,
                        crypto_key_slot: RS_CRYPTO_KEY_SLOT_NONE_U8,
                        tid,
                        tx_retries_limit: 7,
                        tx_ctx: 0,
                    })
                    .is_ok();
            }

            let Some(pn) = next_ccmp_pn(&mut peering.own_mgtk_tx_pn) else {
                return false;
            };
            let hw_slot = if self.use_hw_crypto_for_mesh_data {
                self.hw_slot_for_own_mgtk()
                    .filter(|&s| (s as usize) < HW_CRYPTO_SLOTS)
            } else {
                None
            };
            if let Some(slot) = hw_slot {
                if let Ok(hw_len) = write_hw_ccmp_tx_frame(
                    &mut tx_buf,
                    &hdr,
                    pn,
                    peering.own_mgtk_key_id,
                    &plain_body[..plain_len],
                ) {
                    if io
                        .tx_80211(TxFrameRequest {
                            payload: &tx_buf[..hw_len],
                            rate: rate_dec.phy_rate,
                            flags: flags | (ffi::sys::RS_TX_FLAG_HW_ENCRYPT as u8),
                            crypto_key_slot: slot,
                            tid,
                            tx_retries_limit: 7,
                            tx_ctx: 0,
                        })
                        .is_ok()
                    {
                        self.stats.tx_hw_encrypted = self.stats.tx_hw_encrypted.saturating_add(1);
                        return true;
                    }
                }
            }
            let Ok(enc_len) = ccmp_encrypt_frame(
                &peering.own_mgtk,
                pn,
                peering.own_mgtk_key_id,
                &hdr_buf[..hdr_len],
                &plain_body[..plain_len],
                &mut tx_buf,
            ) else {
                return false;
            };
            let ok = io
                .tx_80211(TxFrameRequest {
                    payload: &tx_buf[..enc_len],
                    rate: rate_dec.phy_rate,
                    flags,
                    crypto_key_slot: RS_CRYPTO_KEY_SLOT_NONE_U8,
                    tid,
                    tx_retries_limit: 7,
                    tx_ctx: 0,
                })
                .is_ok();
            if ok && self.use_hw_crypto_for_mesh_data {
                self.stats.tx_sw_fallback = self.stats.tx_sw_fallback.saturating_add(1);
            }
            return ok;
        }

        // Unicast 4-address Mesh Data: verify peer key readiness & TxAmpduCollector
        // headroom BEFORE consuming `BA seq` or `CCMP PN` so backpressure never leaves
        // sequence/PN holes in the peer's RX BlockAck reorder or CCMP replay windows.
        if peering.cfg.sae_enabled {
            let Some(peer) = peering.find_peer(&ra) else {
                return false;
            };
            if peer.mpm_state != MpmState::Estab || !peer.has_mtk {
                return false;
            }
        }

        // Lock all 8 subframes of an open A-MPDU batch to one PHY rate so Minstrel
        // samples 1:1 per hardware A-MPDU instead of fragmenting batches with 1-packet probes.
        let (phy_rate, ht40) = if let Some(b) = ba.as_deref() {
            if let Some((open_rate, open_flags)) =
                ampdu_tx.open_tail_rate_and_flags(b, &ra, tid)
            {
                (open_rate, (open_flags & (ffi::sys::RS_TX_FLAG_HT40 as u8)) != 0)
            } else {
                let rd = rates.select_rate(&ra, now_us);
                (rd.phy_rate, rd.ht40)
            }
        } else {
            let rd = rates.select_rate(&ra, now_us);
            (rd.phy_rate, rd.ht40)
        };
        let base_flags = {
            let mut f = ffi::sys::RS_TX_FLAG_REPORT_STATUS as u8;
            if ht40 {
                f |= ffi::sys::RS_TX_FLAG_HT40 as u8;
            }
            f
        };
        let hw_slot_opt = if peering.cfg.sae_enabled && self.use_hw_crypto_for_mesh_data {
            self.hw_slot_for_peer(&ra)
                .filter(|&s| (s as usize) < HW_CRYPTO_SLOTS)
        } else {
            None
        };
        let (prep_flags, prep_key_slot, mpdu_len) = if !peering.cfg.sae_enabled {
            (base_flags, RS_CRYPTO_KEY_SLOT_NONE_U8, 32 + plain_len)
        } else if let Some(slot) = hw_slot_opt {
            (
                base_flags | (ffi::sys::RS_TX_FLAG_HW_ENCRYPT as u8),
                slot,
                32 + CCMP_HDR_LEN + plain_len + CCMP_MIC_LEN,
            )
        } else {
            (
                base_flags,
                RS_CRYPTO_KEY_SLOT_NONE_U8,
                32 + CCMP_HDR_LEN + plain_len + CCMP_MIC_LEN,
            )
        };

        if let Some(b) = ba.as_deref() {
            if !ampdu_tx.prepare_for_submit(
                b,
                io,
                &ra,
                tid,
                true,
                mpdu_len,
                phy_rate,
                prep_flags,
                prep_key_slot,
                now_us,
            ) {
                if from_backlog {
                    return false;
                }
                return self.enqueue_tx_backlog(ra, da, sa, ctrl, ethertype, payload);
            }
        }

        let seq_num = match ba.as_deref_mut() {
            Some(b) => b.assign_tx_seq_at(&ra, tid, now_us),
            None => peering.next_seq_num(),
        };
        let mut hdr = MacHeader::data_4addr(
            Some(QOS_MESH_CTRL_PRESENT | (tid as u16)),
            ra,
            peering.cfg.own_mac,
            da,
            sa,
            seq_num,
        );
        hdr.protected_frame = peering.cfg.sae_enabled;
        let mut hdr_buf = [0u8; 32];
        let hdr_len = {
            let mut hw = BufWriter::new(&mut hdr_buf);
            if hdr.write(&mut hw).is_err() {
                return false;
            }
            hw.len()
        };

        let mut flags = base_flags;
        let mut sw_fallback_ctx: Option<(crate::crypto::Key16, u64)> = None;
        let mut used_hw = false;

        let (tx_len, crypto_key_slot) = if !peering.cfg.sae_enabled {
            tx_buf[..hdr_len].copy_from_slice(&hdr_buf[..hdr_len]);
            tx_buf[hdr_len..hdr_len + plain_len].copy_from_slice(&plain_body[..plain_len]);
            (hdr_len + plain_len, RS_CRYPTO_KEY_SLOT_NONE_U8)
        } else {
            let (key_copy, pn) = {
                let Some(peer) = peering.find_peer_mut(&ra) else {
                    return false;
                };
                if peer.mpm_state != MpmState::Estab || !peer.has_mtk {
                    return false;
                }
                let Some(pn) = next_ccmp_pn(&mut peer.tx_pn) else {
                    return false;
                };
                (peer.mtk.clone(), pn)
            };

            if let Some(slot) = hw_slot_opt {
                if let Ok(hw_len) =
                    write_hw_ccmp_tx_frame(&mut tx_buf, &hdr, pn, 0, &plain_body[..plain_len])
                {
                    flags |= ffi::sys::RS_TX_FLAG_HW_ENCRYPT as u8;
                    used_hw = true;
                    sw_fallback_ctx = Some((key_copy, pn));
                    (hw_len, slot)
                } else {
                    let Ok(enc_len) = ccmp_encrypt_frame(
                        &key_copy,
                        pn,
                        0,
                        &hdr_buf[..hdr_len],
                        &plain_body[..plain_len],
                        &mut tx_buf,
                    ) else {
                        return false;
                    };
                    (enc_len, RS_CRYPTO_KEY_SLOT_NONE_U8)
                }
            } else {
                let Ok(enc_len) = ccmp_encrypt_frame(
                    &key_copy,
                    pn,
                    0,
                    &hdr_buf[..hdr_len],
                    &plain_body[..plain_len],
                    &mut tx_buf,
                ) else {
                    return false;
                };
                (enc_len, RS_CRYPTO_KEY_SLOT_NONE_U8)
            }
        };

        let req = TxFrameRequest {
            payload: &tx_buf[..tx_len],
            rate: phy_rate,
            flags,
            crypto_key_slot,
            tid,
            tx_retries_limit: MESH_UNICAST_DATA_TX_RETRIES,
            tx_ctx: 0,
        };
        let ok = if let Some(b) = ba {
            let sent = ampdu_tx
                .submit_frame(b, io, ra, tid, true, req, now_us)
                .is_ok();
            if sent {
                true
            } else if let Some((key_copy, pn)) = sw_fallback_ctx {
                used_hw = false;
                let Ok(enc_len) = ccmp_encrypt_frame(
                    &key_copy,
                    pn,
                    0,
                    &hdr_buf[..hdr_len],
                    &plain_body[..plain_len],
                    &mut tx_buf,
                ) else {
                    return false;
                };
                io.tx_80211(TxFrameRequest {
                    payload: &tx_buf[..enc_len],
                    rate: phy_rate,
                    flags: base_flags,
                    crypto_key_slot: RS_CRYPTO_KEY_SLOT_NONE_U8,
                    tid,
                    tx_retries_limit: MESH_UNICAST_DATA_TX_RETRIES,
                    tx_ctx: 0,
                })
                .is_ok()
            } else {
                false
            }
        } else if io.tx_80211(req).is_ok() {
            true
        } else if let Some((key_copy, pn)) = sw_fallback_ctx {
            used_hw = false;
            let Ok(enc_len) = ccmp_encrypt_frame(
                &key_copy,
                pn,
                0,
                &hdr_buf[..hdr_len],
                &plain_body[..plain_len],
                &mut tx_buf,
            ) else {
                return false;
            };
            io.tx_80211(TxFrameRequest {
                payload: &tx_buf[..enc_len],
                rate: phy_rate,
                flags: base_flags,
                crypto_key_slot: RS_CRYPTO_KEY_SLOT_NONE_U8,
                tid,
                tx_retries_limit: MESH_UNICAST_DATA_TX_RETRIES,
                tx_ctx: 0,
            })
            .is_ok()
        } else {
            false
        };

        if ok && peering.cfg.sae_enabled {
            if used_hw {
                self.stats.tx_hw_encrypted = self.stats.tx_hw_encrypted.saturating_add(1);
            } else if self.use_hw_crypto_for_mesh_data {
                self.stats.tx_sw_fallback = self.stats.tx_sw_fallback.saturating_add(1);
            }
        }
        ok
    }

    #[allow(clippy::too_many_arguments)]
    fn send_unicast_via_next_hop<IO: MacBackendIo>(
        &mut self,
        peering: &mut MeshPeering,
        rates: &mut PeerRateTable,
        ba: &mut BaSessionTable,
        ampdu_tx: &mut TxAmpduCollector,
        dst_mac: &MacAddr,
        src_mac: &MacAddr,
        ethertype: u16,
        payload: &[u8],
        next_hop: &MacAddr,
        now_us: i64,
        io: &mut IO,
    ) -> bool {
        let mesh_dst = self.proxy_lookup(dst_mac, now_us).unwrap_or(*dst_mac);
        let local_src = *src_mac == peering.cfg.own_mac;
        let direct_dst = *dst_mac == mesh_dst;

        self.own_mesh_seqno = self.own_mesh_seqno.wrapping_add(1);
        let seqno = self.own_mesh_seqno;
        let (ae_mode, addr5, addr6) = if local_src && direct_dst {
            (MESH_CTRL_AE_NONE, ZERO_MAC, ZERO_MAC)
        } else {
            (MESH_CTRL_AE_2ADDR, *dst_mac, *src_mac)
        };
        let ctrl = MeshControl {
            flags: ae_mode,
            ae_mode,
            ttl: MESH_FWD_DEFAULT_TTL,
            seqno,
            addr5,
            addr6,
        };
        self.rmc_check_and_insert(&peering.cfg.own_mac, seqno);

        if self.build_and_emit_mesh_data(
            peering, rates, Some(ba), ampdu_tx, *next_hop, mesh_dst, peering.cfg.own_mac, &ctrl,
            ethertype, payload, now_us, io,
        ) {
            self.stats.tx_unicast = self.stats.tx_unicast.saturating_add(1);
            true
        } else {
            false
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn send_flushed_packet<IO: MacBackendIo>(
        &mut self,
        pkt: &PendingPacket,
        next_hop: &MacAddr,
        peering: &mut MeshPeering,
        rates: &mut PeerRateTable,
        ba: &mut BaSessionTable,
        ampdu_tx: &mut TxAmpduCollector,
        now_us: i64,
        io: &mut IO,
    ) -> bool {
        self.send_unicast_via_next_hop(
            peering,
            rates,
            ba,
            ampdu_tx,
            &pkt.dst_mac,
            &pkt.src_mac,
            pkt.ethertype,
            &pkt.payload[..pkt.payload_len],
            next_hop,
            now_us,
            io,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn tx_eth<IO: MacBackendIo>(
        &mut self,
        peering: &mut MeshPeering,
        hwmp: &mut MeshHwmp,
        rates: &mut PeerRateTable,
        ba: &mut BaSessionTable,
        ampdu_tx: &mut TxAmpduCollector,
        dst_mac: &MacAddr,
        src_mac: &MacAddr,
        ethertype: u16,
        payload: &[u8],
        now_us: i64,
        io: &mut IO,
    ) -> bool {
        if payload.len() > MESH_FWD_MAX_PAYLOAD_LEN {
            return false;
        }
        if peering.estab_count() == 0 {
            self.stats.tx_dropped_no_peer = self.stats.tx_dropped_no_peer.saturating_add(1);
            return false;
        }

        // Learn non-mesh local source MACs and advertise via PXU
        if *src_mac != peering.cfg.own_mac && self.learn_local_proxy(src_mac, now_us) {
            self.send_pxu(peering, src_mac, false, io);
        }

        if is_mcast_mac(dst_mac) {
            let local_src = *src_mac == peering.cfg.own_mac;
            let ae_mode = if local_src {
                MESH_CTRL_AE_NONE
            } else {
                MESH_CTRL_AE_1ADDR
            };
            self.own_mesh_seqno = self.own_mesh_seqno.wrapping_add(1);
            let seqno = self.own_mesh_seqno;
            let ctrl = MeshControl {
                flags: ae_mode,
                ae_mode,
                ttl: MESH_FWD_DEFAULT_TTL,
                seqno,
                addr5: if local_src { ZERO_MAC } else { *src_mac },
                addr6: ZERO_MAC,
            };
            self.rmc_check_and_insert(&peering.cfg.own_mac, seqno);

            if self.build_and_emit_mesh_data(
                peering,
                rates,
                Some(ba),
                ampdu_tx,
                *dst_mac,
                *dst_mac,
                peering.cfg.own_mac,
                &ctrl,
                ethertype,
                payload,
                now_us,
                io,
            ) {
                self.stats.tx_multicast = self.stats.tx_multicast.saturating_add(1);
                return true;
            }
            return false;
        }

        let mesh_dst = self.proxy_lookup(dst_mac, now_us).unwrap_or(*dst_mac);
        let resolved_next_hop = hwmp
            .lookup(peering, &mesh_dst, now_us)
            .map(|p| p.next_hop)
            .or_else(|| hwmp.ensure_direct_peer_path(peering, &mesh_dst, now_us));
        if let Some(next_hop) = resolved_next_hop {
            hwmp.mark_tx_path_used(peering, &mesh_dst, now_us);
            return self.send_unicast_via_next_hop(
                peering, rates, ba, ampdu_tx, dst_mac, src_mac, ethertype, payload, &next_hop,
                now_us, io,
            );
        }

        if hwmp.queue_pending(&mesh_dst, dst_mac, src_mac, ethertype, payload, now_us) {
            self.stats.tx_queued = self.stats.tx_queued.saturating_add(1);
            hwmp.trigger_preq(peering, &mesh_dst, now_us, io);
            return true;
        }
        false
    }

    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    pub fn rx_data_frame<IO: MacBackendIo>(
        &mut self,
        peering: &mut MeshPeering,
        hwmp: &mut MeshHwmp,
        rates: &mut PeerRateTable,
        ba: Option<&mut BaSessionTable>,
        ampdu_tx: &mut TxAmpduCollector,
        frame: &[u8],
        hw_crypto_status: RxCryptoStatus,
        now_us: i64,
        io: &mut IO,
    ) {
        if hw_crypto_status == RxCryptoStatus::HwMicErr {
            self.stats.rx_decrypt_errors = self.stats.rx_decrypt_errors.saturating_add(1);
            return;
        }

        let Ok((hdr, hdr_len)) = MacHeader::parse(frame) else {
            return;
        };
        if hdr.frame_type != crate::frame::FrameType::Data
            || (hdr.subtype != FC_STYPE_QOS_DATA && hdr.subtype != FC_STYPE_DATA)
            || hdr.addr2 == peering.cfg.own_mac
        {
            return;
        }

        let own_mac = peering.cfg.own_mac;
        let sae_enabled = peering.cfg.sae_enabled;

        let is_ra_mcast = is_mcast_mac(&hdr.addr1);
        let (mesh_da, mesh_sa) = if is_ra_mcast {
            if hdr.to_ds || !hdr.from_ds || hdr.addr4.is_some() {
                return;
            }
            (hdr.addr1, hdr.addr3)
        } else {
            let Some(a4) = hdr.addr4 else {
                return;
            };
            if !hdr.to_ds || !hdr.from_ds || hdr.addr1 != own_mac {
                return;
            }
            (hdr.addr3, a4)
        };

        let Some(rx_peer) = peering.find_peer_mut(&hdr.addr2) else {
            return;
        };
        if rx_peer.mpm_state != MpmState::Estab {
            return;
        }

        enum PlainSrc {
            Frame(usize, usize),
            Scratch(usize),
        }

        let tid = hdr.qos_ctrl.map_or(0, |q| (q & QOS_TID_MASK) as u8);
        let plain_src = if sae_enabled {
            if !hdr.protected_frame {
                self.stats.rx_decrypt_errors = self.stats.rx_decrypt_errors.saturating_add(1);
                return;
            }

            if hw_crypto_status == RxCryptoStatus::HwOk {
                if frame.len() < hdr_len + CCMP_HDR_LEN + CCMP_MIC_LEN {
                    self.stats.rx_decrypt_errors = self.stats.rx_decrypt_errors.saturating_add(1);
                    return;
                }
                let mut chdr = [0u8; CCMP_HDR_LEN];
                chdr.copy_from_slice(&frame[hdr_len..hdr_len + CCMP_HDR_LEN]);
                let Ok((pn, key_id)) = ccmp_parse_hdr(&chdr) else {
                    self.stats.rx_decrypt_errors = self.stats.rx_decrypt_errors.saturating_add(1);
                    return;
                };
                let (key_valid, replay) = if is_ra_mcast {
                    (
                        rx_peer.has_peer_mgtk && key_id == rx_peer.peer_mgtk_key_id,
                        &mut rx_peer.peer_mgtk_rx_replay[tid as usize],
                    )
                } else {
                    (
                        rx_peer.has_mtk && key_id == 0,
                        &mut rx_peer.rx_replay[tid as usize],
                    )
                };
                if !key_valid {
                    self.stats.rx_decrypt_errors = self.stats.rx_decrypt_errors.saturating_add(1);
                    return;
                }
                if let Some(win) = self.pn_window_mut(&hdr.addr2, is_ra_mcast, tid) {
                    win.sync_from_counter(replay.last());
                    if !win.check(pn) {
                        self.stats.rx_dup_dropped =
                            self.stats.rx_dup_dropped.saturating_add(1);
                        return;
                    }
                    win.commit(pn);
                    if replay.last().is_none_or(|last| pn > last) {
                        replay.commit(pn);
                    }
                } else {
                    if replay.check(pn).is_err() {
                        self.stats.rx_dup_dropped =
                            self.stats.rx_dup_dropped.saturating_add(1);
                        return;
                    }
                    replay.commit(pn);
                }
                self.stats.rx_hw_ok = self.stats.rx_hw_ok.saturating_add(1);
                PlainSrc::Frame(hdr_len + CCMP_HDR_LEN, frame.len() - CCMP_MIC_LEN)
            } else {
                let (key, replay) = if is_ra_mcast {
                    if !rx_peer.has_peer_mgtk {
                        self.stats.rx_decrypt_errors =
                            self.stats.rx_decrypt_errors.saturating_add(1);
                        return;
                    }
                    (
                        &rx_peer.peer_mgtk,
                        &mut rx_peer.peer_mgtk_rx_replay[tid as usize],
                    )
                } else {
                    if !rx_peer.has_mtk {
                        self.stats.rx_decrypt_errors =
                            self.stats.rx_decrypt_errors.saturating_add(1);
                        return;
                    }
                    (&rx_peer.mtk, &mut rx_peer.rx_replay[tid as usize])
                };

                if frame.len() < hdr_len + CCMP_HDR_LEN + CCMP_MIC_LEN {
                    self.stats.rx_decrypt_errors = self.stats.rx_decrypt_errors.saturating_add(1);
                    return;
                }
                let mut chdr = [0u8; CCMP_HDR_LEN];
                chdr.copy_from_slice(&frame[hdr_len..hdr_len + CCMP_HDR_LEN]);
                let Ok((pn, _key_id)) = ccmp_parse_hdr(&chdr) else {
                    self.stats.rx_decrypt_errors = self.stats.rx_decrypt_errors.saturating_add(1);
                    return;
                };

                let use_win = (tid as usize) < PN_WINDOW_TIDS;
                if use_win {
                    let replay_last = replay.last();
                    if let Some(win) = self.pn_window_mut(&hdr.addr2, is_ra_mcast, tid) {
                        win.sync_from_counter(replay_last);
                        if !win.check(pn) {
                            self.stats.rx_dup_dropped =
                                self.stats.rx_dup_dropped.saturating_add(1);
                            return;
                        }
                    }
                }

                let info = if use_win {
                    let Ok(info) = ccmp_decrypt_frame(key, None, frame, &mut self.rx_plain_buf)
                    else {
                        self.stats.rx_decrypt_errors =
                            self.stats.rx_decrypt_errors.saturating_add(1);
                        return;
                    };
                    if let Some(win) = self.pn_window_mut(&hdr.addr2, is_ra_mcast, tid) {
                        win.commit(pn);
                    }
                    if replay.last().is_none_or(|last| pn > last) {
                        replay.commit(pn);
                    }
                    info
                } else {
                    match ccmp_decrypt_frame(key, Some(replay), frame, &mut self.rx_plain_buf) {
                        Ok(info) => info,
                        Err(crate::crypto::CryptoError::Replay) => {
                            self.stats.rx_dup_dropped =
                                self.stats.rx_dup_dropped.saturating_add(1);
                            return;
                        }
                        Err(_) => {
                            self.stats.rx_decrypt_errors =
                                self.stats.rx_decrypt_errors.saturating_add(1);
                            return;
                        }
                    }
                };
                if hw_crypto_status == RxCryptoStatus::HwKeyMiss {
                    self.stats.rx_sw_fallback = self.stats.rx_sw_fallback.saturating_add(1);
                }
                PlainSrc::Scratch(info.plain_len)
            }
        } else {
            if hdr.protected_frame {
                self.stats.rx_decrypt_errors = self.stats.rx_decrypt_errors.saturating_add(1);
                return;
            }
            PlainSrc::Frame(hdr_len, frame.len())
        };

        if let Some(q) = hdr.qos_ctrl {
            if (q & QOS_MESH_CTRL_PRESENT) == 0 {
                return;
            }
        }

        let is_amsdu = hdr.qos_ctrl.is_some_and(|q| (q & QOS_AMSDU_PRESENT) != 0);
        let (mut ctrl, ctrl_end, plain_len) = {
            let plain = match plain_src {
                PlainSrc::Frame(s, e) => &frame[s..e],
                PlainSrc::Scratch(len) => &self.rx_plain_buf[..len],
            };
            let mut pb = BufReader::new(plain);
            let Ok(ctrl) = MeshControl::parse(&mut pb) else {
                return;
            };
            (ctrl, pb.pos(), plain.len())
        };

        if ctrl.ttl == 0 {
            self.stats.rx_ttl_dropped = self.stats.rx_ttl_dropped.saturating_add(1);
            return;
        }
        if self.rmc_check_and_insert(&mesh_sa, ctrl.seqno) {
            self.stats.rx_dup_dropped = self.stats.rx_dup_dropped.saturating_add(1);
            return;
        }

        rx_peer.last_seen_us = now_us;
        hwmp.refresh_on_rx_from_peer(peering, &hdr.addr2, &mesh_sa, now_us);

        if ctrl.ae_mode == MESH_CTRL_AE_1ADDR {
            if ctrl.addr5 != peering.cfg.own_mac && !peering.is_estab(&ctrl.addr5) {
                self.proxy_set_guarded(peering, Some(hwmp), &ctrl.addr5, &mesh_sa, now_us);
            }
        } else if ctrl.ae_mode == MESH_CTRL_AE_2ADDR {
            if ctrl.addr6 != peering.cfg.own_mac && !peering.is_estab(&ctrl.addr6) {
                self.proxy_set_guarded(peering, Some(hwmp), &ctrl.addr6, &mesh_sa, now_us);
            }
        }

        let is_da_mcast = is_mcast_mac(&mesh_da);
        let is_for_me = mesh_da == peering.cfg.own_mac;
        let mut eth = [0u8; 14 + MESH_FWD_MAX_PAYLOAD_LEN];

        if is_amsdu {
            if is_for_me || is_da_mcast {
                let mut pos = ctrl_end;
                while pos + 14 <= plain_len {
                    let (sa, msdu_len, next_pos) = {
                        let plain = match plain_src {
                            PlainSrc::Frame(s, e) => &frame[s..e],
                            PlainSrc::Scratch(len) => &self.rx_plain_buf[..len],
                        };
                        let mut da = ZERO_MAC;
                        let mut sa = ZERO_MAC;
                        da.copy_from_slice(&plain[pos..pos + 6]);
                        sa.copy_from_slice(&plain[pos + 6..pos + 12]);
                        // Mitigate CVE-2020-24588 (FragAttacks): reject forged SNAP header DA.
                        if da == FRAGATTACKS_RFC1042_DA {
                            return;
                        }
                        let sub_len =
                            u16::from_be_bytes([plain[pos + 12], plain[pos + 13]]) as usize;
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
                        if sub_len < 8 || (sub_len - 8) > MESH_FWD_MAX_PAYLOAD_LEN {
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
                        (sa, sub_payload.len(), next_pos)
                    };
                    if sa != peering.cfg.own_mac && sa != mesh_sa && !peering.is_estab(&sa) {
                        self.proxy_set_guarded(peering, Some(hwmp), &sa, &mesh_sa, now_us);
                    }
                    let _ = io.rx_to_netif(
                        ffi::sys::rs_mac_interface_type_t::MESH_1_MAC_INTERFACE_TYPE,
                        &eth[..14 + msdu_len],
                    );
                    self.stats.rx_delivered = self.stats.rx_delivered.saturating_add(1);
                    pos = next_pos;
                }
            }
            return;
        }

        let (eth_dst, eth_src) = match ctrl.ae_mode {
            MESH_CTRL_AE_1ADDR => (mesh_da, ctrl.addr5),
            MESH_CTRL_AE_2ADDR => (ctrl.addr5, ctrl.addr6),
            _ => (mesh_da, mesh_sa),
        };

        let (ethertype, payload_len) = {
            let plain = match plain_src {
                PlainSrc::Frame(s, e) => &frame[s..e],
                PlainSrc::Scratch(len) => &self.rx_plain_buf[..len],
            };
            let mut pb = BufReader::new(&plain[ctrl_end..]);
            let Ok(llc) = LlcSnap::parse(&mut pb) else {
                return;
            };
            let payload = pb.remaining_slice();
            if payload.len() > MESH_FWD_MAX_PAYLOAD_LEN {
                return;
            };
            eth[0..6].copy_from_slice(&eth_dst);
            eth[6..12].copy_from_slice(&eth_src);
            eth[12..14].copy_from_slice(&llc.ethertype.to_be_bytes());
            eth[14..14 + payload.len()].copy_from_slice(payload);
            (llc.ethertype, payload.len())
        };

        if is_for_me || is_da_mcast {
            let _ = io.rx_to_netif(
                ffi::sys::rs_mac_interface_type_t::MESH_1_MAC_INTERFACE_TYPE,
                &eth[..14 + payload_len],
            );
            self.stats.rx_delivered = self.stats.rx_delivered.saturating_add(1);
        }

        let is_from_me = mesh_sa == peering.cfg.own_mac;
        let should_fwd = if is_da_mcast {
            !is_from_me && peering.estab_count() > 1
        } else {
            !is_for_me && !is_from_me
        };
        if should_fwd {
            if ctrl.ttl <= 1 {
                self.stats.fwd_ttl_dropped = self.stats.fwd_ttl_dropped.saturating_add(1);
                return;
            }
            ctrl.ttl -= 1;
            let payload = &eth[14..14 + payload_len];

            if is_da_mcast {
                if self.build_and_emit_mesh_data(
                    peering, rates, ba, ampdu_tx, mesh_da, mesh_da, mesh_sa, &ctrl,
                    ethertype, payload, now_us, io,
                ) {
                    self.stats.fwd_tx = self.stats.fwd_tx.saturating_add(1);
                }
            } else if let Some(next_hop) = hwmp
                .lookup(peering, &mesh_da, now_us)
                .map(|p| p.next_hop)
                .or_else(|| hwmp.ensure_direct_peer_path(peering, &mesh_da, now_us))
            {
                hwmp.mark_tx_path_used(peering, &mesh_da, now_us);
                if self.build_and_emit_mesh_data(
                    peering, rates, ba, ampdu_tx, next_hop, mesh_da, mesh_sa, &ctrl,
                    ethertype, payload, now_us, io,
                ) {
                    self.stats.fwd_tx = self.stats.fwd_tx.saturating_add(1);
                }
            } else {
                self.stats.fwd_no_path = self.stats.fwd_no_path.saturating_add(1);
                hwmp.send_perr_no_path(peering, &mesh_da, now_us, io);
            }
        }
    }

    pub fn tick(&mut self, now_us: i64) {
        for e in &mut self.proxy_table {
            if e.in_use && now_us.saturating_sub(e.last_seen_us) > MESH_FWD_PROXY_TIMEOUT_US {
                *e = MeshProxyEntry::empty();
                self.stats.proxy_expired = self.stats.proxy_expired.saturating_add(1);
            }
        }
        for e in &mut self.local_proxies {
            if e.in_use && now_us.saturating_sub(e.last_seen_us) > MESH_FWD_PROXY_TIMEOUT_US {
                *e = LocalProxyEntry::empty();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mesh_peering::MeshPeeringConfig;
    use crate::types::{ChannelBandwidth, OperatingMode, RxFrameMeta};

    struct TxRecord {
        payload: std::vec::Vec<u8>,
        flags: u8,
        crypto_key_slot: u8,
        tx_retries_limit: u8,
    }

    struct MockIo {
        tx: std::vec::Vec<std::vec::Vec<u8>>,
        tx_records: std::vec::Vec<TxRecord>,
        rx_eth: std::vec::Vec<std::vec::Vec<u8>>,
        hw_keys: [Option<(MacAddr, bool)>; HW_CRYPTO_SLOTS],
        allow_hw_crypto: bool,
        fail_hw_tx: bool,
        seed: u64,
    }

    impl MockIo {
        fn new() -> Self {
            Self {
                tx: std::vec::Vec::new(),
                tx_records: std::vec::Vec::new(),
                rx_eth: std::vec::Vec::new(),
                hw_keys: [None; HW_CRYPTO_SLOTS],
                allow_hw_crypto: true,
                fail_hw_tx: false,
                seed: 77,
            }
        }
    }

    impl MacBackendIo for MockIo {
        fn now_us(&self) -> i64 { 0 }
        fn fill_random(&mut self, out: &mut [u8]) -> Result<(), ()> {
            for b in out.iter_mut() {
                self.seed = self.seed.wrapping_mul(6364136223846793005).wrapping_add(1);
                *b = (self.seed >> 33) as u8;
            }
            Ok(())
        }
        fn tx_80211(&mut self, req: TxFrameRequest<'_>) -> Result<(), ()> {
            if self.fail_hw_tx && (req.flags & (ffi::sys::RS_TX_FLAG_HW_ENCRYPT as u8)) != 0 {
                return Err(());
            }
            self.tx.push(req.payload.to_vec());
            self.tx_records.push(TxRecord {
                payload: req.payload.to_vec(),
                flags: req.flags,
                crypto_key_slot: req.crypto_key_slot,
                tx_retries_limit: req.tx_retries_limit,
            });
            Ok(())
        }
        fn tx_ampdu_batch(&mut self, reqs: &[TxFrameRequest<'_>], _: u8, flags: u8, crypto_key_slot: u8, _: u32, _: usize) -> Result<(), ()> {
            for r in reqs {
                self.tx.push(r.payload.to_vec());
                self.tx_records.push(TxRecord {
                    payload: r.payload.to_vec(),
                    flags,
                    crypto_key_slot,
                    tx_retries_limit: r.tx_retries_limit,
                });
            }
            Ok(())
        }
        fn rx_to_netif(&mut self, _: ffi::sys::rs_mac_interface_type_t, eth: &[u8]) -> Result<(), ()> {
            self.rx_eth.push(eth.to_vec());
            Ok(())
        }
        fn mark_iface_up(&mut self, _: ffi::sys::rs_mac_interface_type_t) {}
        fn mark_iface_down(&mut self, _: ffi::sys::rs_mac_interface_type_t) {}
        fn change_channel_ex(&mut self, _: u8, _: ChannelBandwidth) {}
        fn set_operating_mode(&mut self, _: OperatingMode) {}
        fn filters_set_scanning(&mut self, _: u8, _: &MacAddr) {}
        fn filters_set_client(&mut self, _: u8, _: &MacAddr, _: &MacAddr) {}
        fn filters_set_ap(&mut self, _: u8, _: &MacAddr) {}
        fn filters_set_mesh(&mut self, _: u8, _: &MacAddr) {}
        fn hw_crypto_set_key(&mut self, slot: u8, mac: &MacAddr, _: KeyCipher, _: &[u8; 16], is_pairwise: bool) -> bool {
            if !self.allow_hw_crypto || (slot as usize) >= HW_CRYPTO_SLOTS {
                return false;
            }
            self.hw_keys[slot as usize] = Some((*mac, is_pairwise));
            true
        }
        fn hw_crypto_clear_key(&mut self, slot: u8) {
            if (slot as usize) < HW_CRYPTO_SLOTS {
                self.hw_keys[slot as usize] = None;
            }
        }
        fn hw_ba_rx_setup(&mut self, _: &MacAddr, _: u8, _: u16, _: u8) -> bool { true }
        fn hw_ba_rx_teardown(&mut self, _: &MacAddr, _: u8) {}
        fn get_iface_mac(&self, _: ffi::sys::rs_mac_interface_type_t) -> MacAddr { ZERO_MAC }
        fn post_wifi_event(&mut self, _: i32, _: &[u8]) {}
        fn notify_coex_tbtt(&mut self) {}
        fn log(&self, _: u8, _: &str, _: &str) {}
    }

    fn setup_pair() -> (MeshPeering, MeshPeering, MockIo, MockIo) {
        let mac_a = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
        let mac_b = [0x02, 0x00, 0x00, 0x00, 0x00, 0x02];
        let mut io_a = MockIo::new();
        let mut io_b = MockIo::new();
        let mut pa = MeshPeering::empty();
        let mut pb = MeshPeering::empty();
        for (p, mac, io) in [(&mut pa, mac_a, &mut io_a), (&mut pb, mac_b, &mut io_b)] {
            let mut cfg = MeshPeeringConfig::default();
            cfg.own_mac = mac;
            cfg.sae_enabled = false;
            cfg.mesh_id[..4].copy_from_slice(b"mesh");
            cfg.mesh_id_len = 4;
            p.init(cfg, 0, io);
        }
        pb.send_beacon(100, &mut io_b);
        let meta = RxFrameMeta {
            rssi: -50, rate: 0x0B, mcs: 0, sig_mode: 0, cwb: false, sgi: false,
            channel: 1, secondary_channel: 0, filter_match: 0, timestamp_us: 0,
            hw_crypto: RxCryptoStatus::None,
        };
        for _ in 0..4 {
            for f in io_b.tx.drain(..) {
                let (h, hl) = MacHeader::parse(&f).unwrap();
                pa.rx_mgmt_frame(&h, hl, &f, &f[hl..], &meta, 200, &mut io_a);
            }
            for f in io_a.tx.drain(..) {
                let (h, hl) = MacHeader::parse(&f).unwrap();
                pb.rx_mgmt_frame(&h, hl, &f, &f[hl..], &meta, 300, &mut io_b);
            }
        }
        assert!(pa.is_estab(&mac_b));
        assert!(pb.is_estab(&mac_a));
        (pa, pb, io_a, io_b)
    }

    #[test]
    fn pxu_pxuc_proxy_learning_expiry_and_purge() {
        let mac_a = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
        let _mac_b = [0x02, 0x00, 0x00, 0x00, 0x00, 0x02];
        let ext_mac = [0x02, 0x99, 0x88, 0x77, 0x66, 0x55];

        let (mut pa, mut pb, mut io_a, mut io_b) = setup_pair();
        let mut ha = MeshHwmp::empty();
        let mut hb = MeshHwmp::empty();
        ha.init(crate::mesh_hwmp::MeshRootMode::NonRoot, 5000, 0);
        hb.init(crate::mesh_hwmp::MeshRootMode::NonRoot, 5000, 0);
        let mut fa = MeshFwd::empty();
        let mut fb = MeshFwd::empty();
        fa.init(false);
        fb.init(false);
        let mut ra = PeerRateTable::new();
        let mut ba = BaSessionTable::new();
        let mut aa = TxAmpduCollector::new();

        // Node A sends multicast Ethernet frame on behalf of external MAC -> triggers PXU
        assert!(fa.tx_eth(&mut pa, &mut ha, &mut ra, &mut ba, &mut aa, &BROADCAST_MAC, &ext_mac, 0x0800, b"hi", 1_000, &mut io_a));
        assert_eq!(fa.stats.pxu_tx, 1);

        // Node B receives PXU -> learns proxy & replies with PXUC
        for f in io_a.tx.drain(..) {
            let (h, hl) = MacHeader::parse(&f).unwrap();
            if h.subtype == FC_STYPE_ACTION {
                fb.rx_action_body(&mut pb, &h, &f[hl..], 2_000, &mut io_b);
            }
        }
        assert_eq!(fb.stats.pxu_rx, 1);
        assert_eq!(fb.stats.pxuc_tx, 1);
        assert_eq!(fb.proxy_lookup(&ext_mac, 2_000), Some(mac_a));

        // Node A receives PXUC
        for f in io_b.tx.drain(..) {
            let (h, hl) = MacHeader::parse(&f).unwrap();
            if h.subtype == FC_STYPE_ACTION {
                fa.rx_action_body(&mut pa, &h, &f[hl..], 3_000, &mut io_a);
            }
        }
        assert_eq!(fa.stats.pxuc_rx, 1);

        // Peer loss purges proxy entries for mac_a
        fb.on_peer_lost(&mac_a, &mut io_b);
        assert_eq!(fb.proxy_lookup(&ext_mac, 3_000), None);
        assert_eq!(fb.stats.proxy_purged, 1);

        // Proxy expiry removes stale entries after MESH_FWD_PROXY_TIMEOUT_US
        assert!(fb.proxy_set(&ext_mac, &mac_a, 10_000));
        fb.tick(10_000 + MESH_FWD_PROXY_TIMEOUT_US + 1);
        assert_eq!(fb.proxy_lookup(&ext_mac, 10_000 + MESH_FWD_PROXY_TIMEOUT_US + 1), None);
        assert_eq!(fb.stats.proxy_expired, 1);

        // PXU claiming local MAC or established direct peer MAC must be ignored
        let mut pxu_buf = [0u8; 128];
        let mut w = BufWriter::new(&mut pxu_buf);
        let mac_b = [0x02, 0x00, 0x00, 0x00, 0x00, 0x02];
        let mut proxied_addrs = [ZERO_MAC; PXU_MAX_ADDRS];
        proxied_addrs[0] = mac_b;
        proxied_addrs[1] = mac_a;
        let pxu = PxuIe {
            flags: 0,
            seqno: 99,
            num_proxied: 2,
            proxy_addr: mac_a,
            proxied_addrs,
        };
        MacHeader::mgmt(FC_STYPE_ACTION, mac_b, mac_a, mac_a, 1)
            .write(&mut w)
            .unwrap();
        w.write_u8(crate::frame::ACTION_CAT_MESH).unwrap();
        w.write_u8(ACTION_MESH_PROXY_UPDATE).unwrap();
        pxu.write(&mut w).unwrap();
        let (h, hl) = MacHeader::parse(w.written()).unwrap();
        fb.rx_action_body(&mut pb, &h, &w.written()[hl..], 11_000, &mut io_b);
        assert_eq!(fb.proxy_lookup(&mac_b, 11_000), None);
        assert_eq!(fb.proxy_lookup(&mac_a, 11_000), None);
    }

    fn setup_sae_peering_pair() -> (MeshPeering, MeshPeering, MockIo, MockIo) {
        let mac_a = [0x02, 0x00, 0x00, 0x00, 0x00, 0x11];
        let mac_b = [0x02, 0x00, 0x00, 0x00, 0x00, 0x22];
        let mut io_a = MockIo::new();
        let mut io_b = MockIo::new();
        io_a.seed = 111;
        io_b.seed = 222;
        let mut pa = MeshPeering::empty();
        let mut pb = MeshPeering::empty();
        for (p, mac, io) in [(&mut pa, mac_a, &mut io_a), (&mut pb, mac_b, &mut io_b)] {
            let mut cfg = MeshPeeringConfig::default();
            cfg.own_mac = mac;
            cfg.sae_enabled = true;
            cfg.h2e_enabled = true;
            cfg.pmf_enabled = true;
            cfg.mesh_id[..8].copy_from_slice(b"hw-ccmp!");
            cfg.mesh_id_len = 8;
            cfg.passphrase[..12].copy_from_slice(b"test-mesh-pw");
            cfg.passphrase_len = 12;
            p.init(cfg, 0, io);
        }
        let meta = RxFrameMeta {
            rssi: -45, rate: 0x0B, mcs: 0, sig_mode: 0, cwb: false, sgi: false,
            channel: 1, secondary_channel: 0, filter_match: 0, timestamp_us: 0,
            hw_crypto: RxCryptoStatus::None,
        };
        let mut t = 1_000i64;
        pb.send_beacon(t, &mut io_b);
        for _ in 0..16 {
            let from_b: std::vec::Vec<_> = io_b.tx.drain(..).collect();
            for f in from_b {
                if let Ok((h, hl)) = MacHeader::parse(&f) {
                    pa.rx_mgmt_frame(&h, hl, &f, &f[hl..], &meta, t + 200, &mut io_a);
                }
            }
            let from_a: std::vec::Vec<_> = io_a.tx.drain(..).collect();
            for f in from_a {
                if let Ok((h, hl)) = MacHeader::parse(&f) {
                    pb.rx_mgmt_frame(&h, hl, &f, &f[hl..], &meta, t + 300, &mut io_b);
                }
            }
            pa.tick(t + 400, &mut io_a);
            pb.tick(t + 400, &mut io_b);
            if pa.is_estab(&mac_b) && pb.is_estab(&mac_a) {
                break;
            }
            t += 100_000;
        }
        io_a.tx_records.clear();
        io_b.tx_records.clear();
        assert!(pa.is_estab(&mac_b));
        assert!(pb.is_estab(&mac_a));
        (pa, pb, io_a, io_b)
    }

    fn build_synthetic_hw_ok_frame(
        hdr: &MacHeader,
        pn: u64,
        key_id: u8,
        payload: &[u8],
    ) -> std::vec::Vec<u8> {
        let mut body = [0u8; 96];
        let blen = {
            let mut w = BufWriter::new(&mut body);
            MeshControl {
                flags: MESH_CTRL_AE_NONE,
                ae_mode: MESH_CTRL_AE_NONE,
                ttl: 10,
                seqno: pn as u32,
                addr5: ZERO_MAC,
                addr6: ZERO_MAC,
            }
            .write(&mut w)
            .unwrap();
            LlcSnap { ethertype: 0x0800 }.write(&mut w).unwrap();
            w.write_bytes(payload).unwrap();
            w.len()
        };
        let mut out = [0u8; 160];
        let len = write_hw_ccmp_tx_frame(&mut out, hdr, pn, key_id, &body[..blen]).unwrap();
        out[..len].to_vec()
    }

    #[test]
    fn hw_ccmp_ptk_and_mgtk_offload_dispatch_and_slot_release() {
        let mac_a = [0x02, 0x00, 0x00, 0x00, 0x00, 0x11];
        let mac_b = [0x02, 0x00, 0x00, 0x00, 0x00, 0x22];
        let (mut pa, _pb, mut io_a, _io_b) = setup_sae_peering_pair();
        let mut ha = MeshHwmp::empty();
        ha.init(crate::mesh_hwmp::MeshRootMode::NonRoot, 5000, 0);
        let mut fa = MeshFwd::empty();
        fa.init(true);
        let mut ra = PeerRateTable::new();
        let mut aa = TxAmpduCollector::new();

        fa.on_peer_estab(&pa, &mac_b, true, &mut io_a);
        let ptk_slot = fa.hw_slot_for_peer(&mac_b).expect("pairwise MTK slot");
        let own_mgtk_slot = fa.hw_slot_for_own_mgtk().expect("own MGTK slot");
        let peer_mgtk_slot = fa.hw_slot_for_peer_mgtk(&mac_b).expect("peer MGTK slot");
        assert_eq!(io_a.hw_keys[ptk_slot as usize], Some((mac_b, true)));
        assert_eq!(io_a.hw_keys[own_mgtk_slot as usize], Some((mac_a, false)));
        assert_eq!(io_a.hw_keys[peer_mgtk_slot as usize], Some((mac_b, false)));
        assert_eq!(fa.hw_slots_used(), 3);

        // Unicast 4-address TX uses HW offload with pairwise slot and key_id 0
        let ctrl = MeshControl {
            flags: MESH_CTRL_AE_NONE,
            ae_mode: MESH_CTRL_AE_NONE,
            ttl: 10,
            seqno: 1,
            addr5: ZERO_MAC,
            addr6: ZERO_MAC,
        };
        assert!(fa.build_and_emit_mesh_data(
            &mut pa, &mut ra, None, &mut aa, mac_b, mac_b, mac_a, &ctrl, 0x0800, b"hw-uc", 10_000, &mut io_a
        ));
        let uc = io_a.tx_records.pop().unwrap();
        assert_ne!(uc.flags & (ffi::sys::RS_TX_FLAG_HW_ENCRYPT as u8), 0);
        assert_eq!(uc.crypto_key_slot, ptk_slot);
        let (uc_hdr, uc_hlen) = MacHeader::parse(&uc.payload).unwrap();
        assert!(uc_hdr.protected_frame);
        let mut uc_chdr = [0u8; CCMP_HDR_LEN];
        uc_chdr.copy_from_slice(&uc.payload[uc_hlen..uc_hlen + CCMP_HDR_LEN]);
        let (uc_pn, uc_kid) = ccmp_parse_hdr(&uc_chdr).unwrap();
        assert_eq!(uc_kid, 0);
        assert!(uc_pn >= 1);
        assert_eq!(fa.stats.tx_hw_encrypted, 1);

        // Multicast 3-address TX uses HW offload with own MGTK slot and own_mgtk_key_id
        let mut mctrl = ctrl;
        mctrl.seqno = 2;
        assert!(fa.build_and_emit_mesh_data(
            &mut pa, &mut ra, None, &mut aa, BROADCAST_MAC, BROADCAST_MAC, mac_a, &mctrl, 0x0800, b"hw-mc", 11_000, &mut io_a
        ));
        let mc = io_a.tx_records.pop().unwrap();
        assert_ne!(mc.flags & (ffi::sys::RS_TX_FLAG_HW_ENCRYPT as u8), 0);
        assert_eq!(mc.crypto_key_slot, own_mgtk_slot);
        let (mc_hdr, mc_hlen) = MacHeader::parse(&mc.payload).unwrap();
        assert!(mc_hdr.protected_frame);
        let mut mc_chdr = [0u8; CCMP_HDR_LEN];
        mc_chdr.copy_from_slice(&mc.payload[mc_hlen..mc_hlen + CCMP_HDR_LEN]);
        let (mc_pn, mc_kid) = ccmp_parse_hdr(&mc_chdr).unwrap();
        assert_eq!(mc_kid, pa.own_mgtk_key_id);
        assert!(mc_pn >= 1);
        assert_eq!(fa.stats.tx_hw_encrypted, 2);

        // When backend rejects HW_ENCRYPT TX on multicast, falls back cleanly to SW CCMP
        io_a.fail_hw_tx = true;
        mctrl.seqno = 3;
        assert!(fa.build_and_emit_mesh_data(
            &mut pa, &mut ra, None, &mut aa, BROADCAST_MAC, BROADCAST_MAC, mac_a, &mctrl, 0x0800, b"sw-fb-mc", 12_000, &mut io_a
        ));
        let mc_fb = io_a.tx_records.pop().unwrap();
        assert_eq!(mc_fb.flags & (ffi::sys::RS_TX_FLAG_HW_ENCRYPT as u8), 0);
        assert_eq!(mc_fb.crypto_key_slot, RS_CRYPTO_KEY_SLOT_NONE_U8);
        assert_eq!(fa.stats.tx_sw_fallback, 1);

        // When backend rejects HW_ENCRYPT TX on unicast (direct path), falls back cleanly to SW CCMP
        mctrl.seqno = 4;
        assert!(fa.build_and_emit_mesh_data(
            &mut pa, &mut ra, None, &mut aa, mac_b, mac_b, mac_a, &mctrl, 0x0800, b"sw-fb-uc", 13_000, &mut io_a
        ));
        let uc_fb = io_a.tx_records.pop().unwrap();
        assert_eq!(uc_fb.flags & (ffi::sys::RS_TX_FLAG_HW_ENCRYPT as u8), 0);
        assert_eq!(uc_fb.crypto_key_slot, RS_CRYPTO_KEY_SLOT_NONE_U8);
        assert_eq!(fa.stats.tx_sw_fallback, 2);

        // Peer loss clears pairwise MTK + peer MGTK, leaving own MGTK until cleared
        fa.on_peer_lost(&mac_b, &mut io_a);
        assert_eq!(fa.hw_slot_for_peer(&mac_b), None);
        assert_eq!(fa.hw_slot_for_peer_mgtk(&mac_b), None);
        assert_eq!(fa.hw_slot_for_own_mgtk(), Some(own_mgtk_slot));
        assert_eq!(io_a.hw_keys[ptk_slot as usize], None);
        assert_eq!(io_a.hw_keys[peer_mgtk_slot as usize], None);

        fa.clear_own_mgtk_hw_key(&mut io_a);
        assert_eq!(fa.hw_slot_for_own_mgtk(), None);
        assert_eq!(io_a.hw_keys[own_mgtk_slot as usize], None);
        assert_eq!(fa.hw_slots_used(), 0);
    }

    #[test]
    fn hw_ccmp_rx_key_id_replay_and_sw_fallback_checks() {
        let mac_a = [0x02, 0x00, 0x00, 0x00, 0x00, 0x11];
        let mac_b = [0x02, 0x00, 0x00, 0x00, 0x00, 0x22];
        let (mut pa, mut pb, mut io_a, mut io_b) = setup_sae_peering_pair();
        let mut ha = MeshHwmp::empty();
        let mut hb = MeshHwmp::empty();
        ha.init(crate::mesh_hwmp::MeshRootMode::NonRoot, 5000, 0);
        hb.init(crate::mesh_hwmp::MeshRootMode::NonRoot, 5000, 0);
        let mut fa = MeshFwd::empty();
        let mut fb = MeshFwd::empty();
        fa.init(true);
        fb.init(true);
        let mut ra = PeerRateTable::new();
        let mut rb = PeerRateTable::new();
        let mut aa = TxAmpduCollector::new();
        let mut ab = TxAmpduCollector::new();

        // Install keys with backend rejecting all HW slots -> pure SW fallback on TX
        io_a.allow_hw_crypto = false;
        fa.on_peer_estab(&pa, &mac_b, true, &mut io_a);
        assert_eq!(fa.hw_slots_used(), 0);

        let ctrl = MeshControl {
            flags: MESH_CTRL_AE_NONE,
            ae_mode: MESH_CTRL_AE_NONE,
            ttl: 10,
            seqno: 100,
            addr5: ZERO_MAC,
            addr6: ZERO_MAC,
        };
        assert!(fa.build_and_emit_mesh_data(
            &mut pa, &mut ra, None, &mut aa, mac_b, mac_b, mac_a, &ctrl, 0x0800, b"sw-only", 20_000, &mut io_a
        ));
        let sw_rec = io_a.tx_records.pop().unwrap();
        assert_eq!(sw_rec.flags & (ffi::sys::RS_TX_FLAG_HW_ENCRYPT as u8), 0);
        assert_eq!(sw_rec.crypto_key_slot, RS_CRYPTO_KEY_SLOT_NONE_U8);
        assert_eq!(sw_rec.tx_retries_limit, 10);
        assert_eq!(fa.stats.tx_sw_fallback, 1);

        // RX with HwKeyMiss falls back cleanly to SW CCMP decrypt and verifies MIC/PN
        fb.rx_data_frame(
            &mut pb, &mut hb, &mut rb, None, &mut ab, &sw_rec.payload,
            RxCryptoStatus::HwKeyMiss, 21_000, &mut io_b,
        );
        assert_eq!(fb.stats.rx_sw_fallback, 1);
        assert_eq!(fb.stats.rx_delivered, 1);
        assert_eq!(&io_b.rx_eth[0][14..], b"sw-only");

        // Replaying the exact same frame on HwKeyMiss must fail replay check as rx_dup_dropped
        fb.rx_data_frame(
            &mut pb, &mut hb, &mut rb, None, &mut ab, &sw_rec.payload,
            RxCryptoStatus::HwKeyMiss, 22_000, &mut io_b,
        );
        assert_eq!(fb.stats.rx_decrypt_errors, 0);
        assert_eq!(fb.stats.rx_dup_dropped, 1);
        assert_eq!(fb.stats.rx_delivered, 1);

        // Unicast HW_OK with wrong key_id (1 instead of 0) must be rejected as rx_decrypt_errors
        let uc_hdr = MacHeader::data_4addr(
            Some(QOS_MESH_CTRL_PRESENT), mac_b, mac_a, mac_b, mac_a, 10,
        );
        let bad_uc_kid = build_synthetic_hw_ok_frame(&uc_hdr, 50, 1, b"bad-kid");
        fb.rx_data_frame(
            &mut pb, &mut hb, &mut rb, None, &mut ab, &bad_uc_kid,
            RxCryptoStatus::HwOk, 23_000, &mut io_b,
        );
        assert_eq!(fb.stats.rx_decrypt_errors, 1);
        assert_eq!(fb.stats.rx_dup_dropped, 1);
        assert_eq!(fb.stats.rx_hw_ok, 0);

        // Valid unicast HW_OK with key_id 0 and monotonic PN succeeds
        let good_uc = build_synthetic_hw_ok_frame(&uc_hdr, 51, 0, b"good-uc");
        fb.rx_data_frame(
            &mut pb, &mut hb, &mut rb, None, &mut ab, &good_uc,
            RxCryptoStatus::HwOk, 24_000, &mut io_b,
        );
        assert_eq!(fb.stats.rx_hw_ok, 1);
        assert_eq!(fb.stats.rx_delivered, 2);
        assert_eq!(&io_b.rx_eth[1][14..], b"good-uc");

        // Replayed unicast HW_OK PN must be rejected as rx_dup_dropped
        let replay_uc = build_synthetic_hw_ok_frame(&uc_hdr, 51, 0, b"replay");
        fb.rx_data_frame(
            &mut pb, &mut hb, &mut rb, None, &mut ab, &replay_uc,
            RxCryptoStatus::HwOk, 25_000, &mut io_b,
        );
        assert_eq!(fb.stats.rx_decrypt_errors, 1);
        assert_eq!(fb.stats.rx_dup_dropped, 2);
        assert_eq!(fb.stats.rx_hw_ok, 1);

        // Multicast HW_OK with wrong key_id (0 instead of peer_mgtk_key_id=1) must be rejected as rx_decrypt_errors
        let mc_hdr = MacHeader::data_3addr(
            Some(0), false, true, BROADCAST_MAC, mac_a, mac_a, 11,
        );
        let mut mc_hdr_mesh = mc_hdr;
        if let Some(ref mut q) = mc_hdr_mesh.qos_ctrl {
            *q |= QOS_MESH_CTRL_PRESENT;
        }
        let bad_mc_kid = build_synthetic_hw_ok_frame(&mc_hdr_mesh, 60, 0, b"bad-mc");
        fb.rx_data_frame(
            &mut pb, &mut hb, &mut rb, None, &mut ab, &bad_mc_kid,
            RxCryptoStatus::HwOk, 26_000, &mut io_b,
        );
        assert_eq!(fb.stats.rx_decrypt_errors, 2);
        assert_eq!(fb.stats.rx_dup_dropped, 2);

        // Valid multicast HW_OK with matching peer_mgtk_key_id=1 succeeds
        let good_mc = build_synthetic_hw_ok_frame(&mc_hdr_mesh, 61, 1, b"good-mc");
        fb.rx_data_frame(
            &mut pb, &mut hb, &mut rb, None, &mut ab, &good_mc,
            RxCryptoStatus::HwOk, 27_000, &mut io_b,
        );
        assert_eq!(fb.stats.rx_hw_ok, 2);
        assert_eq!(fb.stats.rx_delivered, 3);
        assert_eq!(&io_b.rx_eth[2][14..], b"good-mc");
    }

    #[test]
    fn hw_slot_exhaustion_falls_back_gracefully() {
        let mac_a = [0x02, 0x00, 0x00, 0x00, 0x00, 0x11];
        let mac_b = [0x02, 0x00, 0x00, 0x00, 0x00, 0x22];
        let (mut pa, _pb, mut io_a, _io_b) = setup_sae_peering_pair();
        let mut fa = MeshFwd::empty();
        fa.init(true);
        let mut ra = PeerRateTable::new();
        let mut aa = TxAmpduCollector::new();

        // Fill all HW_CRYPTO_SLOTS with synthetic pairwise entries
        for i in 0..HW_CRYPTO_SLOTS {
            let fake = [0x02, 0xFE, 0x00, 0x00, 0x00, i as u8];
            fa.hw_key_slots[i] = HwKeySlot::Pairwise(fake);
        }
        assert_eq!(fa.hw_slots_used(), HW_CRYPTO_SLOTS);

        // Peer establishment must not overwrite existing slots or panic
        fa.on_peer_estab(&pa, &mac_b, true, &mut io_a);
        assert_eq!(fa.hw_slot_for_peer(&mac_b), None);
        assert_eq!(fa.hw_slot_for_own_mgtk(), None);
        assert_eq!(fa.hw_slots_used(), HW_CRYPTO_SLOTS);

        // TX to mac_b falls back cleanly to SW CCMP-128
        let ctrl = MeshControl {
            flags: MESH_CTRL_AE_NONE,
            ae_mode: MESH_CTRL_AE_NONE,
            ttl: 10,
            seqno: 500,
            addr5: ZERO_MAC,
            addr6: ZERO_MAC,
        };
        assert!(fa.build_and_emit_mesh_data(
            &mut pa, &mut ra, None, &mut aa, mac_b, mac_b, mac_a, &ctrl, 0x0800, b"slot-full", 30_000, &mut io_a
        ));
        let rec = io_a.tx_records.pop().unwrap();
        assert_eq!(rec.flags & (ffi::sys::RS_TX_FLAG_HW_ENCRYPT as u8), 0);
        assert_eq!(rec.crypto_key_slot, RS_CRYPTO_KEY_SLOT_NONE_U8);
        assert_eq!(fa.stats.tx_sw_fallback, 1);
    }

    #[test]
    fn set_hw_crypto_for_mesh_data_clears_slots_on_disable() {
        let mac_b = [0x02, 0x00, 0x00, 0x00, 0x00, 0x22];
        let (pa, _pb, mut io_a, _io_b) = setup_sae_peering_pair();
        let mut fa = MeshFwd::empty();
        fa.init(true);

        fa.on_peer_estab(&pa, &mac_b, true, &mut io_a);
        assert!(fa.hw_slots_used() >= 2);
        assert!(io_a.hw_keys.iter().any(|k| k.is_some()));

        // Re-enabling while already enabled preserves allocated slots.
        fa.set_hw_crypto_for_mesh_data(true, &mut io_a);
        assert!(fa.use_hw_crypto_for_mesh_data);
        assert!(fa.hw_slots_used() >= 2);

        // Transitioning true -> false clears all HW key slots.
        fa.set_hw_crypto_for_mesh_data(false, &mut io_a);
        assert!(!fa.use_hw_crypto_for_mesh_data);
        assert_eq!(fa.hw_slots_used(), 0);
        assert!(io_a.hw_keys.iter().all(|k| k.is_none()));

        // Transitioning false -> true re-enables flag cleanly.
        fa.set_hw_crypto_for_mesh_data(true, &mut io_a);
        assert!(fa.use_hw_crypto_for_mesh_data);
        assert_eq!(fa.hw_slots_used(), 0);
    }

    fn build_sw_ccmp_mesh_uc_frame(
        peering_src: &MeshPeering,
        dst: MacAddr,
        src: MacAddr,
        pn: u64,
        mesh_seqno: u32,
        seq_num: u16,
        payload: &[u8],
    ) -> std::vec::Vec<u8> {
        let mut hdr = MacHeader::data_4addr(Some(QOS_MESH_CTRL_PRESENT), dst, src, dst, src, seq_num);
        hdr.protected_frame = true;
        let mut hdr_buf = [0u8; 32];
        let hdr_len = {
            let mut w = BufWriter::new(&mut hdr_buf);
            hdr.write(&mut w).unwrap();
            w.len()
        };
        let mut plain = [0u8; 96];
        let plain_len = {
            let mut w = BufWriter::new(&mut plain);
            MeshControl {
                flags: MESH_CTRL_AE_NONE,
                ae_mode: MESH_CTRL_AE_NONE,
                ttl: 10,
                seqno: mesh_seqno,
                addr5: ZERO_MAC,
                addr6: ZERO_MAC,
            }
            .write(&mut w)
            .unwrap();
            LlcSnap { ethertype: 0x0800 }.write(&mut w).unwrap();
            w.write_bytes(payload).unwrap();
            w.len()
        };
        let key = &peering_src.find_peer(&dst).unwrap().mtk;
        let mut out = [0u8; 160];
        let len = ccmp_encrypt_frame(key, pn, 0, &hdr_buf[..hdr_len], &plain[..plain_len], &mut out)
            .unwrap();
        out[..len].to_vec()
    }

    #[test]
    fn rx_sliding_replay_window_accepts_out_of_order_and_rejects_dups_and_stale() {
        let mac_a = [0x02, 0x00, 0x00, 0x00, 0x00, 0x11];
        let mac_b = [0x02, 0x00, 0x00, 0x00, 0x00, 0x22];
        let (pa, mut pb, _io_a, mut io_b) = setup_sae_peering_pair();
        let mut hb = MeshHwmp::empty();
        hb.init(crate::mesh_hwmp::MeshRootMode::NonRoot, 5000, 0);
        let mut fb = MeshFwd::empty();
        fb.init(false);
        let mut rb = PeerRateTable::new();
        let mut ab = TxAmpduCollector::new();

        // Out-of-order valid SW-decrypted frames: PN 10, 12, 11 must all succeed.
        let f10 = build_sw_ccmp_mesh_uc_frame(&pa, mac_b, mac_a, 10, 10, 10, b"pn10");
        let f12 = build_sw_ccmp_mesh_uc_frame(&pa, mac_b, mac_a, 12, 12, 12, b"pn12");
        let f11 = build_sw_ccmp_mesh_uc_frame(&pa, mac_b, mac_a, 11, 11, 11, b"pn11");
        for f in [&f10, &f12, &f11] {
            fb.rx_data_frame(&mut pb, &mut hb, &mut rb, None, &mut ab, f, RxCryptoStatus::None, 1_000, &mut io_b);
        }
        assert_eq!(fb.stats.rx_decrypt_errors, 0);
        assert_eq!(fb.stats.rx_delivered, 3);

        // Duplicate PN 11 must be rejected as rx_dup_dropped without inflating rx_decrypt_errors.
        fb.rx_data_frame(&mut pb, &mut hb, &mut rb, None, &mut ab, &f11, RxCryptoStatus::None, 1_100, &mut io_b);
        assert_eq!(fb.stats.rx_decrypt_errors, 0);
        assert_eq!(fb.stats.rx_dup_dropped, 1);
        assert_eq!(fb.stats.rx_delivered, 3);

        // Advance to PN 100, then stale PN 36 (diff == 64) must be rejected as rx_dup_dropped.
        let f100 = build_sw_ccmp_mesh_uc_frame(&pa, mac_b, mac_a, 100, 100, 100, b"pn100");
        let f36 = build_sw_ccmp_mesh_uc_frame(&pa, mac_b, mac_a, 36, 36, 36, b"pn36");
        fb.rx_data_frame(&mut pb, &mut hb, &mut rb, None, &mut ab, &f100, RxCryptoStatus::None, 1_200, &mut io_b);
        fb.rx_data_frame(&mut pb, &mut hb, &mut rb, None, &mut ab, &f36, RxCryptoStatus::None, 1_300, &mut io_b);
        assert_eq!(fb.stats.rx_decrypt_errors, 0);
        assert_eq!(fb.stats.rx_dup_dropped, 2);
        assert_eq!(fb.stats.rx_delivered, 4);

        // Corrupt MIC at PN 200 must increment rx_decrypt_errors and NOT advance the replay window.
        let mut bad200 = build_sw_ccmp_mesh_uc_frame(&pa, mac_b, mac_a, 200, 200, 200, b"bad200");
        let last = bad200.len() - 1;
        bad200[last] ^= 0xFF;
        fb.rx_data_frame(&mut pb, &mut hb, &mut rb, None, &mut ab, &bad200, RxCryptoStatus::None, 1_400, &mut io_b);
        assert_eq!(fb.stats.rx_decrypt_errors, 1);
        assert_eq!(fb.stats.rx_dup_dropped, 2);

        // Valid PN 101 must still be accepted (even if PN 200 failed MIC).
        let f101 = build_sw_ccmp_mesh_uc_frame(&pa, mac_b, mac_a, 101, 101, 101, b"pn101");
        fb.rx_data_frame(&mut pb, &mut hb, &mut rb, None, &mut ab, &f101, RxCryptoStatus::None, 1_500, &mut io_b);
        assert_eq!(fb.stats.rx_decrypt_errors, 1);
        assert_eq!(fb.stats.rx_dup_dropped, 2);
        assert_eq!(fb.stats.rx_delivered, 5);

        // Same out-of-order acceptance on HwOk path (PN 150, 148).
        let uc_hdr = MacHeader::data_4addr(Some(QOS_MESH_CTRL_PRESENT), mac_b, mac_a, mac_b, mac_a, 150);
        let h150 = build_synthetic_hw_ok_frame(&uc_hdr, 150, 0, b"hw150");
        let h148 = build_synthetic_hw_ok_frame(&uc_hdr, 148, 0, b"hw148");
        fb.rx_data_frame(&mut pb, &mut hb, &mut rb, None, &mut ab, &h150, RxCryptoStatus::HwOk, 1_600, &mut io_b);
        fb.rx_data_frame(&mut pb, &mut hb, &mut rb, None, &mut ab, &h148, RxCryptoStatus::HwOk, 1_700, &mut io_b);
        assert_eq!(fb.stats.rx_decrypt_errors, 1);
        assert_eq!(fb.stats.rx_dup_dropped, 2);
        assert_eq!(fb.stats.rx_delivered, 7);
    }

    #[test]
    fn mesh_rx_ccmp_amsdu_unpacks_two_large_subframes_and_blocks_fragattacks_da() {
        let mac_a = [0x02, 0x00, 0x00, 0x00, 0x00, 0x11];
        let mac_b = [0x02, 0x00, 0x00, 0x00, 0x00, 0x22];
        let ext_client = [0x02, 0x60, 0x00, 0x00, 0x00, 0x99];
        let (pa, mut pb, _io_a, mut io_b) = setup_sae_peering_pair();
        let mut hb = MeshHwmp::empty();
        hb.init(crate::mesh_hwmp::MeshRootMode::NonRoot, 5000, 0);
        let mut fb = MeshFwd::empty();
        fb.init(false);
        let mut rb = PeerRateTable::new();
        let mut ab = TxAmpduCollector::new();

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

        let build_mesh_amsdu = |pn: u64, seqno: u32, subframes: &[u8]| -> std::vec::Vec<u8> {
            let mut hdr = MacHeader::data_4addr(
                Some(QOS_MESH_CTRL_PRESENT | QOS_AMSDU_PRESENT),
                mac_b,
                mac_a,
                mac_b,
                mac_a,
                pn as u16,
            );
            hdr.protected_frame = true;
            let mut hbuf = [0u8; 32];
            let hlen = {
                let mut hw = BufWriter::new(&mut hbuf);
                hdr.write(&mut hw).unwrap();
                hw.len()
            };
            let mut plain = std::vec::Vec::with_capacity(6 + subframes.len());
            let mut ctrl_buf = [0u8; 18];
            let clen = {
                let mut cw = BufWriter::new(&mut ctrl_buf);
                MeshControl {
                    flags: MESH_CTRL_AE_NONE,
                    ae_mode: MESH_CTRL_AE_NONE,
                    ttl: 10,
                    seqno,
                    addr5: ZERO_MAC,
                    addr6: ZERO_MAC,
                }
                .write(&mut cw)
                .unwrap();
                cw.len()
            };
            plain.extend_from_slice(&ctrl_buf[..clen]);
            plain.extend_from_slice(subframes);
            let key = &pa.find_peer(&mac_b).unwrap().mtk;
            let mut enc = std::vec![0u8; hlen + 8 + plain.len() + 8];
            let elen = ccmp_encrypt_frame(key, pn, 0, &hbuf[..hlen], &plain, &mut enc).unwrap();
            enc.truncate(elen);
            enc
        };

        let seg1 = [0xC3u8; 1460];
        let seg2 = [0xD4u8; 1460];
        let mut subs_ok = std::vec::Vec::new();
        append_subframe(&mut subs_ok, ext_client, mac_a, &seg1, true);
        append_subframe(&mut subs_ok, ext_client, mac_a, &seg2, false);
        let f_ok = build_mesh_amsdu(1, 1, &subs_ok);
        fb.rx_data_frame(&mut pb, &mut hb, &mut rb, None, &mut ab, &f_ok, RxCryptoStatus::None, 2_000, &mut io_b);
        assert_eq!(fb.stats.rx_decrypt_errors, 0);
        assert_eq!(fb.stats.rx_delivered, 2);
        assert_eq!(io_b.rx_eth.len(), 2);
        assert_eq!(&io_b.rx_eth[0][14..], &seg1);
        assert_eq!(&io_b.rx_eth[1][14..], &seg2);

        // FragAttacks DA aa:aa:03:00:00:00 must be rejected.
        let mut subs_bad = std::vec::Vec::new();
        append_subframe(&mut subs_bad, FRAGATTACKS_RFC1042_DA, mac_a, b"bad", false);
        let f_bad = build_mesh_amsdu(2, 2, &subs_bad);
        fb.rx_data_frame(&mut pb, &mut hb, &mut rb, None, &mut ab, &f_bad, RxCryptoStatus::None, 3_000, &mut io_b);
        assert_eq!(fb.stats.rx_delivered, 2);
    }

    #[test]
    fn active_direct_peer_path_stays_alive_past_timeout_and_single_peer_mcast_is_not_echoed() {
        let mac_a = [0x02, 0x00, 0x00, 0x00, 0x00, 0x11];
        let mac_b = [0x02, 0x00, 0x00, 0x00, 0x00, 0x22];
        let ext_gw = [0x02, 0x77, 0x00, 0x00, 0x00, 0x01];
        let (mut pa, mut pb, mut io_a, mut io_b) = setup_sae_peering_pair();
        let mut ha = MeshHwmp::empty();
        let mut hb = MeshHwmp::empty();
        ha.init(crate::mesh_hwmp::MeshRootMode::NonRoot, 5000, 0);
        hb.init(crate::mesh_hwmp::MeshRootMode::NonRoot, 5000, 0);
        let mut fa = MeshFwd::empty();
        let mut fb = MeshFwd::empty();
        fa.init(false);
        fb.init(false);
        let mut ra = PeerRateTable::new();
        let mut rb = PeerRateTable::new();
        let mut ba = BaSessionTable::new();
        let mut bb = BaSessionTable::new();
        let mut aa = TxAmpduCollector::new();
        let mut ab = TxAmpduCollector::new();

        // Bind external gateway behind direct ESTAB peer mac_b.
        assert!(fa.proxy_set_guarded(&pa, Some(&ha), &ext_gw, &mac_b, 1_000));

        // Stream unicast packets every 500 ms for 15 seconds (> 2.9x MESH_HWMP_PATH_TIMEOUT_US):
        // direct 1-hop path must install immediately without PREQ and never expire mid-stream.
        let mut t = 10_000i64;
        for step in 0..30u32 {
            t += 500_000;
            ha.tick(&mut pa, t, &mut io_a);
            assert!(fa.tx_eth(
                &mut pa, &mut ha, &mut ra, &mut ba, &mut aa,
                &ext_gw, &mac_a, 0x0800, &step.to_be_bytes(), t, &mut io_a,
            ));
        }
        assert_eq!(fa.stats.tx_queued, 0);
        assert_eq!(ha.stats.preq_tx, 0);
        assert_eq!(ha.stats.pending_dropped, 0);
        assert_eq!(io_a.tx_records.len(), 30);

        // Single-peer multicast RX on Node B (`estab_count == 1`) delivers locally without re-echoing `fwd_tx`.
        io_a.tx_records.clear();
        assert!(fa.tx_eth(
            &mut pa, &mut ha, &mut ra, &mut ba, &mut aa,
            &BROADCAST_MAC, &ext_gw, 0x0806, b"arp-who-has", t + 1_000, &mut io_a,
        ));
        // Pop the multicast data frame (after PXU action frame if emitted).
        let mc_frame = io_a
            .tx_records
            .iter()
            .rev()
            .find(|r| {
                MacHeader::parse(&r.payload)
                    .is_ok_and(|(h, _)| h.frame_type == crate::frame::FrameType::Data)
            })
            .unwrap()
            .payload
            .clone();
        io_b.tx_records.clear();
        fb.rx_data_frame(
            &mut pb, &mut hb, &mut rb, Some(&mut bb), &mut ab,
            &mc_frame, RxCryptoStatus::None, t + 2_000, &mut io_b,
        );
        assert_eq!(fb.stats.rx_delivered, 1);
        assert_eq!(fb.stats.fwd_tx, 0);
        assert!(io_b.tx_records.is_empty());
    }

    #[test]
    fn proxy_set_guarded_pins_better_metric_gate_and_fails_over_on_peer_loss_or_age() {
        let own = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
        let fast_gate = [0x02, 0x00, 0x00, 0x00, 0x00, 0x02];
        let slow_gate = [0x02, 0x00, 0x00, 0x00, 0x00, 0x03];
        let wired_gw = [0x02, 0x99, 0x00, 0x00, 0x00, 0xFE];

        let mut io = MockIo::new();
        let mut peering = MeshPeering::empty();
        let mut own_cfg = MeshPeeringConfig::default();
        own_cfg.own_mac = own;
        own_cfg.sae_enabled = false;
        own_cfg.mesh_id[..4].copy_from_slice(b"mesh");
        own_cfg.mesh_id_len = 4;
        assert!(peering.init(own_cfg, 0, &mut io));
        let meta = RxFrameMeta {
            rssi: -50, rate: 0x0B, mcs: 0, sig_mode: 0, cwb: false, sgi: false,
            channel: 1, secondary_channel: 0, filter_match: 0, timestamp_us: 0,
            hw_crypto: RxCryptoStatus::None,
        };
        for gate_mac in [fast_gate, slow_gate] {
            let mut gp = MeshPeering::empty();
            let mut gcfg = MeshPeeringConfig::default();
            gcfg.own_mac = gate_mac;
            gcfg.sae_enabled = false;
            gcfg.mesh_id[..4].copy_from_slice(b"mesh");
            gcfg.mesh_id_len = 4;
            let mut gio = MockIo::new();
            assert!(gp.init(gcfg, 0, &mut gio));
            gp.send_beacon(100, &mut gio);
            for _ in 0..4 {
                for f in gio.tx.drain(..) {
                    let (h, hl) = MacHeader::parse(&f).unwrap();
                    peering.rx_mgmt_frame(&h, hl, &f, &f[hl..], &meta, 200, &mut io);
                }
                for f in io.tx.drain(..) {
                    let (h, hl) = MacHeader::parse(&f).unwrap();
                    gp.rx_mgmt_frame(&h, hl, &f, &f[hl..], &meta, 300, &mut gio);
                }
            }
            assert!(peering.is_estab(&gate_mac));
        }

        // Fast gate at 72.2 Mbps (722 -> metric ~86), slow gate at 6.0 Mbps (60 -> metric ~211).
        peering.update_peer_metric(&fast_gate, 722, 0);
        peering.update_peer_metric(&slow_gate, 60, 0);
        assert!(
            peering.find_peer(&fast_gate).unwrap().airtime_metric
                < peering.find_peer(&slow_gate).unwrap().airtime_metric
        );

        let mut fwd = MeshFwd::empty();
        fwd.init(false);

        // Slow gate broadcast arrives first -> recorded; fast gate arrives 2 ms later -> upgrades immediately!
        assert!(fwd.proxy_set_guarded(&peering, None, &wired_gw, &slow_gate, 100_000));
        assert_eq!(fwd.proxy_lookup(&wired_gw, 100_000), Some(slow_gate));
        assert!(fwd.proxy_set_guarded(&peering, None, &wired_gw, &fast_gate, 102_000));
        assert_eq!(fwd.proxy_lookup(&wired_gw, 102_000), Some(fast_gate));

        // Retried broadcast from slow gate within 5 s guard window must NOT hijack proxy_table!
        assert!(!fwd.proxy_set_guarded(&peering, None, &wired_gw, &slow_gate, 250_000));
        assert_eq!(fwd.proxy_lookup(&wired_gw, 250_000), Some(fast_gate));

        // After 5 s without refreshing fast_gate, failover to slow_gate is permitted.
        assert!(fwd.proxy_set_guarded(&peering, None, &wired_gw, &slow_gate, 5_300_000));
        assert_eq!(fwd.proxy_lookup(&wired_gw, 5_300_000), Some(slow_gate));

        // Re-pin fast_gate, then close fast_gate -> immediate failover to slow_gate within < 5 s.
        assert!(fwd.proxy_set_guarded(&peering, None, &wired_gw, &fast_gate, 5_310_000));
        peering.close_peer(&fast_gate, 55, 5_320_000, &mut io);
        assert!(!peering.is_estab(&fast_gate));
        assert!(fwd.proxy_set_guarded(&peering, None, &wired_gw, &slow_gate, 5_325_000));
        assert_eq!(fwd.proxy_lookup(&wired_gw, 5_325_000), Some(slow_gate));
    }
}
