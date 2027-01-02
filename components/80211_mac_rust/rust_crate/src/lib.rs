#![cfg_attr(all(not(test), any(target_arch = "xtensa", target_os = "none")), no_std)]

extern crate openmac_crypto;
extern crate openmac_idf_sys;

pub mod ampdu;
pub mod ap;
pub mod crypto;
pub mod ffi;
pub mod frame;
pub mod interface;
pub mod mesh_ap;
pub mod mesh_fwd;
pub mod mesh_hwmp;
pub mod mesh_node;
pub mod mesh_peering;
pub mod rate;
pub mod rsna;
pub mod sta;
pub mod types;

use core::cell::UnsafeCell;
use core::mem::ManuallyDrop;
#[cfg(not(all(
    openmac_target_esp32s3,
    any(target_arch = "xtensa", target_os = "none")
)))]
use core::mem::MaybeUninit;
use core::sync::atomic::{AtomicU32, Ordering};

use ampdu::{BaSessionTable, TxAmpduCollector, DEFAULT_ADDBA_TIMEOUT_US, DEFAULT_REORDER_TIMEOUT_US, MAX_AMPDU_FRAME_LEN};
use ap::{ApConfig, ApCore, MAX_AP_CLIENTS};
use ffi::sys;
use frame::{
    MacHeader, FC_STYPE_ASSOC_REQ, FC_STYPE_ASSOC_RESP, FC_STYPE_BEACON, FC_STYPE_PROBE_REQ,
    FC_STYPE_PROBE_RESP, FC_STYPE_REASSOC_REQ, FC_STYPE_REASSOC_RESP, FC_TYPE_CTRL, FC_TYPE_DATA,
    FC_TYPE_MGMT,
};
use mesh_ap::MeshApStack;
use mesh_node::{MeshConfig, MeshNode};
use mesh_peering::MESH_MAX_PEERS;
use rate::PeerRateTable;
use sta::{auth_mode_to_idf, BaRxScratch, StaConfig, StaCore, StaState, STA_MAX_SCAN_RESULTS};
use types::{
    ChannelBandwidth, HardwareBackendIo, KeyCipher, MacAddr, MacBackendIo, MacCommand,
    MacCommandKind, OpenMacConfig, OperatingMode, RxCryptoStatus, RxFrameMeta, TxFrameRequest,
    TxOutcome, BROADCAST_MAC, ZERO_MAC,
};

const PWCTRL_INTERVAL_US: i64 = 1_000_000;
const STATS_LOG_INTERVAL_US: i64 = 10_000_000;
const AMPDU_FLUSH_AGE_US: i64 = 2_000;

#[cfg(openmac_target_esp32s3)]
const TX_SW_QUEUE_SLOTS: usize = 64;
#[cfg(not(openmac_target_esp32s3))]
const TX_SW_QUEUE_SLOTS: usize = 8;
const TX_SW_MAX_FRAME_LEN: usize = 1632;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct TxSwSlot {
    buf: [u8; TX_SW_MAX_FRAME_LEN],
    len: u16,
    flags: u8,
    crypto_key_slot: u8,
    tid: u8,
    tx_retries_limit: u8,
    rate: u32,
    tx_ctx: usize,
    queued_us: i64,
}

impl TxSwSlot {
    const fn zeroed() -> Self {
        Self {
            buf: [0u8; TX_SW_MAX_FRAME_LEN],
            len: 0,
            flags: 0,
            crypto_key_slot: 0,
            tid: 0,
            tx_retries_limit: 0,
            rate: 0,
            tx_ctx: 0,
            queued_us: 0,
        }
    }
}

/// Compact snapshot of SoftAP authorised client power-save state so `tx_sw_q_ap`
/// and `QueuedBackendIo` can park/skip sleeping (`PM=1`) stations and purge
/// disconnected stations without borrow conflicts on `StackStorage`.
#[derive(Clone, Copy)]
struct ApClientSleepTable {
    active: bool,
    ap_mac: MacAddr,
    auth_macs: [MacAddr; MAX_AP_CLIENTS],
    sleeping_mask: u8,
}

impl ApClientSleepTable {
    const fn inactive() -> Self {
        Self {
            active: false,
            ap_mac: ZERO_MAC,
            auth_macs: [ZERO_MAC; MAX_AP_CLIENTS],
            sleeping_mask: 0,
        }
    }

    #[inline]
    fn find_idx(&self, mac: &MacAddr) -> Option<usize> {
        if !self.active || *mac == ZERO_MAC {
            return None;
        }
        let mut i = 0;
        while i < MAX_AP_CLIENTS {
            if self.auth_macs[i] == *mac {
                return Some(i);
            }
            i += 1;
        }
        None
    }

    #[inline]
    fn is_sleeping(&self, ra: &MacAddr) -> bool {
        if (ra[0] & 0x01) != 0 {
            return false;
        }
        self.find_idx(ra)
            .is_some_and(|idx| (self.sleeping_mask & (1u8 << idx)) != 0)
    }

    #[inline]
    fn is_disconnected_unicast(&self, ra: &MacAddr) -> bool {
        if !self.active || (ra[0] & 0x01) != 0 {
            return false;
        }
        self.find_idx(ra).is_none()
    }

    #[inline]
    fn set_client_sleeping(&mut self, mac: &MacAddr, sleeping: bool) {
        if let Some(idx) = self.find_idx(mac) {
            if sleeping {
                self.sleeping_mask |= 1u8 << idx;
            } else {
                self.sleeping_mask &= !(1u8 << idx);
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PsPollQueueResult {
    Empty,
    Sent,
    Backpressured,
}

/// Drop-free, zero-init-valid software TX ring buffering 802.11 Data frames ahead
/// of ESP32-S3's 3 hardware data TX slots (`slots 1..=3`). Separate instances are
/// maintained for Mesh/STA (`tx_sw_q_mesh`) and SoftAP (`tx_sw_q_ap`) so SoftAP
/// contention or client `PM=1` sleep never head-of-line blocks Mesh traffic.
#[repr(C)]
pub struct TxSwQueue {
    slots: [TxSwSlot; TX_SW_QUEUE_SLOTS],
    head: usize,
    span: usize,
    count: usize,
    dropped: u32,
}

impl TxSwQueue {
    pub const fn empty() -> Self {
        Self {
            slots: [TxSwSlot::zeroed(); TX_SW_QUEUE_SLOTS],
            head: 0,
            span: 0,
            count: 0,
            dropped: 0,
        }
    }

    pub fn clear(&mut self) {
        let mut i = 0;
        while i < self.span {
            let idx = (self.head + i) % TX_SW_QUEUE_SLOTS;
            self.slots[idx].len = 0;
            i += 1;
        }
        self.head = 0;
        self.span = 0;
        self.count = 0;
    }

    pub fn reset(&mut self) {
        self.clear();
        self.dropped = 0;
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.count
    }

    #[inline]
    pub fn dropped(&self) -> u32 {
        self.dropped
    }

    fn trim_ends(&mut self) {
        while self.span > 0 && self.slots[self.head].len == 0 {
            self.head = (self.head + 1) % TX_SW_QUEUE_SLOTS;
            self.span -= 1;
        }
        while self.span > 0 {
            let tail_prev = (self.head + self.span - 1) % TX_SW_QUEUE_SLOTS;
            if self.slots[tail_prev].len == 0 {
                self.span -= 1;
            } else {
                break;
            }
        }
        if self.span == 0 {
            self.head = 0;
            self.count = 0;
        }
    }

    /// Slides live (`len > 0`) entries together when interior tombstones left by
    /// out-of-turn awake-client drains cause `span == TX_SW_QUEUE_SLOTS` while `count < TX_SW_QUEUE_SLOTS`.
    fn compact(&mut self) {
        if self.count == 0 {
            self.head = 0;
            self.span = 0;
            return;
        }
        if self.span == self.count {
            return;
        }
        let mut write_off = 0usize;
        let mut read_off = 0usize;
        while read_off < self.span {
            let r_idx = (self.head + read_off) % TX_SW_QUEUE_SLOTS;
            if self.slots[r_idx].len > 0 {
                if write_off != read_off {
                    let w_idx = (self.head + write_off) % TX_SW_QUEUE_SLOTS;
                    self.slots[w_idx] = self.slots[r_idx];
                    self.slots[r_idx].len = 0;
                }
                write_off += 1;
            }
            read_off += 1;
        }
        self.span = write_off;
        self.count = write_off;
    }

    pub fn enqueue(&mut self, req: &TxFrameRequest<'_>, now_us: i64) -> Result<(), ()> {
        if req.payload.is_empty()
            || req.payload.len() > TX_SW_MAX_FRAME_LEN
            || self.count >= TX_SW_QUEUE_SLOTS
        {
            self.dropped = self.dropped.saturating_add(1);
            return Err(());
        }
        self.trim_ends();
        if self.span >= TX_SW_QUEUE_SLOTS {
            self.compact();
        }
        if self.span >= TX_SW_QUEUE_SLOTS {
            self.dropped = self.dropped.saturating_add(1);
            return Err(());
        }
        let tail = (self.head + self.span) % TX_SW_QUEUE_SLOTS;
        let slot = &mut self.slots[tail];
        slot.buf[..req.payload.len()].copy_from_slice(req.payload);
        slot.len = req.payload.len() as u16;
        slot.rate = req.rate;
        slot.flags = req.flags;
        slot.crypto_key_slot = req.crypto_key_slot;
        slot.tid = req.tid;
        slot.tx_retries_limit = req.tx_retries_limit;
        slot.tx_ctx = req.tx_ctx;
        slot.queued_us = now_us;
        self.span += 1;
        self.count += 1;
        Ok(())
    }

    #[inline]
    fn slot_ra(slot: &TxSwSlot) -> MacAddr {
        if (slot.len as usize) >= 10 {
            [
                slot.buf[4],
                slot.buf[5],
                slot.buf[6],
                slot.buf[7],
                slot.buf[8],
                slot.buf[9],
            ]
        } else {
            ZERO_MAC
        }
    }

    pub fn has_frames_for_ra(&self, ra: &MacAddr) -> bool {
        let mut off = 0usize;
        while off < self.span {
            let idx = (self.head + off) % TX_SW_QUEUE_SLOTS;
            let slot = &self.slots[idx];
            if slot.len > 0 && Self::slot_ra(slot) == *ra {
                return true;
            }
            off += 1;
        }
        false
    }

    pub fn count_frames_for_ra(&self, ra: &MacAddr) -> usize {
        let mut n = 0usize;
        let mut off = 0usize;
        while off < self.span {
            let idx = (self.head + off) % TX_SW_QUEUE_SLOTS;
            let slot = &self.slots[idx];
            if slot.len > 0 && Self::slot_ra(slot) == *ra {
                n += 1;
            }
            off += 1;
        }
        n
    }

    /// Returns `true` when at least one queued SoftAP frame is immediately runnable
    /// (multicast or addressed to an awake connected client).
    pub(crate) fn has_runnable_ap(&self, sleep_tbl: &ApClientSleepTable) -> bool {
        if self.count == 0 {
            return false;
        }
        let mut off = 0usize;
        while off < self.span {
            let idx = (self.head + off) % TX_SW_QUEUE_SLOTS;
            let slot = &self.slots[idx];
            if slot.len > 0 {
                let ra = Self::slot_ra(slot);
                if !sleep_tbl.is_disconnected_unicast(&ra) && !sleep_tbl.is_sleeping(&ra) {
                    return true;
                }
            }
            off += 1;
        }
        false
    }

    /// Computes the SoftAP `external_tim_mask` bitmask of connected clients that
    /// currently have frames buffered in `tx_sw_q_ap`.
    pub(crate) fn ap_tim_mask(&self, sleep_tbl: &ApClientSleepTable) -> u8 {
        if self.count == 0 || !sleep_tbl.active {
            return 0;
        }
        let mut mask = 0u8;
        let mut off = 0usize;
        while off < self.span {
            let idx = (self.head + off) % TX_SW_QUEUE_SLOTS;
            let slot = &self.slots[idx];
            if slot.len > 0 {
                let ra = Self::slot_ra(slot);
                if let Some(c_idx) = sleep_tbl.find_idx(&ra) {
                    mask |= 1u8 << c_idx;
                }
            }
            off += 1;
        }
        mask
    }

    /// Pops and transmits at most 1 frame from a pure FIFO ring (`tx_sw_q_mesh`).
    /// Returns `true` if a frame was transmitted, `false` if empty or HW backpressured.
    pub fn drain_one_fifo<IO: MacBackendIo>(&mut self, io: &mut IO) -> bool {
        self.trim_ends();
        if self.count == 0 || self.span == 0 {
            return false;
        }
        let slot = &self.slots[self.head];
        let len = slot.len as usize;
        if len == 0 || len > TX_SW_MAX_FRAME_LEN {
            self.slots[self.head].len = 0;
            self.count = self.count.saturating_sub(1);
            self.trim_ends();
            return false;
        }
        let req = TxFrameRequest {
            payload: &slot.buf[..len],
            rate: slot.rate,
            flags: slot.flags,
            crypto_key_slot: slot.crypto_key_slot,
            tid: slot.tid,
            tx_retries_limit: slot.tx_retries_limit,
            tx_ctx: slot.tx_ctx,
        };
        if io.tx_80211(req).is_ok() {
            self.slots[self.head].len = 0;
            self.count = self.count.saturating_sub(1);
            self.trim_ends();
            true
        } else {
            false
        }
    }

    pub fn drain_fifo<IO: MacBackendIo>(&mut self, io: &mut IO) {
        while self.drain_one_fifo(io) {}
    }

    /// Purges disconnected or expired (> `PS_QUEUE_EXPIRE_US`) SoftAP entries and
    /// transmits at most 1 runnable frame (skipping sleeping `PM=1` clients while
    /// preserving strict per-client FIFO ordering).
    pub(crate) fn drain_one_ap<IO: MacBackendIo>(
        &mut self,
        sleep_tbl: &ApClientSleepTable,
        now_us: i64,
        io: &mut IO,
    ) -> bool {
        if self.count == 0 {
            return false;
        }
        let mut sent = false;
        let mut off = 0usize;
        while off < self.span {
            let idx = (self.head + off) % TX_SW_QUEUE_SLOTS;
            let len = self.slots[idx].len as usize;
            if len == 0 {
                off += 1;
                continue;
            }
            if len > TX_SW_MAX_FRAME_LEN {
                self.slots[idx].len = 0;
                self.count = self.count.saturating_sub(1);
                off += 1;
                continue;
            }
            let ra = Self::slot_ra(&self.slots[idx]);
            let expired =
                now_us.saturating_sub(self.slots[idx].queued_us) > ap::PS_QUEUE_EXPIRE_US;
            if expired || sleep_tbl.is_disconnected_unicast(&ra) {
                self.slots[idx].len = 0;
                self.count = self.count.saturating_sub(1);
                off += 1;
                continue;
            }
            if sleep_tbl.is_sleeping(&ra) {
                // Keep parked in `tx_sw_q_ap` until PM=0 or PS-Poll; continue scanning
                // so other awake SoftAP clients are never HoL-blocked.
                off += 1;
                continue;
            }
            let slot = &self.slots[idx];
            let req = TxFrameRequest {
                payload: &slot.buf[..len],
                rate: slot.rate,
                flags: slot.flags,
                crypto_key_slot: slot.crypto_key_slot,
                tid: slot.tid,
                tx_retries_limit: slot.tx_retries_limit,
                tx_ctx: slot.tx_ctx,
            };
            if io.tx_80211(req).is_ok() {
                self.slots[idx].len = 0;
                self.count = self.count.saturating_sub(1);
                sent = true;
            }
            break;
        }
        self.trim_ends();
        sent
    }

    pub(crate) fn drain_ap<IO: MacBackendIo>(
        &mut self,
        sleep_tbl: &ApClientSleepTable,
        now_us: i64,
        io: &mut IO,
    ) {
        // First sweep any expired/disconnected entries even if HW slots are full.
        if self.count > 0 {
            let mut off = 0usize;
            while off < self.span {
                let idx = (self.head + off) % TX_SW_QUEUE_SLOTS;
                if self.slots[idx].len > 0 {
                    let ra = Self::slot_ra(&self.slots[idx]);
                    let expired =
                        now_us.saturating_sub(self.slots[idx].queued_us) > ap::PS_QUEUE_EXPIRE_US;
                    if expired || sleep_tbl.is_disconnected_unicast(&ra) {
                        self.slots[idx].len = 0;
                        self.count = self.count.saturating_sub(1);
                    }
                }
                off += 1;
            }
            self.trim_ends();
        }
        while self.drain_one_ap(sleep_tbl, now_us, io) {}
    }

    /// Serves an incoming `PS-Poll` from `ra` out of `tx_sw_q_ap` ahead of `ApCore::ps_pool`
    /// so pre-encrypted lower-PN frames never get overtaken by unencrypted `ps_pool` frames.
    fn pop_one_for_ps_poll<IO: MacBackendIo>(
        &mut self,
        ra: &MacAddr,
        extra_ps_queued: usize,
        now_us: i64,
        io: &mut IO,
    ) -> PsPollQueueResult {
        if self.count == 0 {
            return PsPollQueueResult::Empty;
        }
        // Purge expired frames for `ra` first.
        let mut live_for_ra = 0usize;
        let mut first_idx: Option<usize> = None;
        let mut off = 0usize;
        while off < self.span {
            let idx = (self.head + off) % TX_SW_QUEUE_SLOTS;
            if self.slots[idx].len > 0 && Self::slot_ra(&self.slots[idx]) == *ra {
                if now_us.saturating_sub(self.slots[idx].queued_us) > ap::PS_QUEUE_EXPIRE_US {
                    self.slots[idx].len = 0;
                    self.count = self.count.saturating_sub(1);
                } else {
                    if first_idx.is_none() {
                        first_idx = Some(idx);
                    }
                    live_for_ra += 1;
                }
            }
            off += 1;
        }
        self.trim_ends();
        let Some(idx) = first_idx else {
            return PsPollQueueResult::Empty;
        };
        let more_data = (live_for_ra.saturating_sub(1) + extra_ps_queued) > 0;
        // IEEE 802.11 CCMP AAD masks out FC1.MoreData (`0x20`), so updating bit 5 on
        // a pre-encrypted MPDU preserves CCMP MIC validity.
        if (self.slots[idx].len as usize) >= 2 {
            if more_data {
                self.slots[idx].buf[1] |= 0x20;
            } else {
                self.slots[idx].buf[1] &= !0x20;
            }
        }
        let len = self.slots[idx].len as usize;
        let slot = &self.slots[idx];
        let req = TxFrameRequest {
            payload: &slot.buf[..len],
            rate: slot.rate,
            flags: slot.flags,
            crypto_key_slot: slot.crypto_key_slot,
            tid: slot.tid,
            tx_retries_limit: slot.tx_retries_limit,
            tx_ctx: slot.tx_ctx,
        };
        if io.tx_80211(req).is_ok() {
            self.slots[idx].len = 0;
            self.count = self.count.saturating_sub(1);
            self.trim_ends();
            PsPollQueueResult::Sent
        } else {
            PsPollQueueResult::Backpressured
        }
    }
}

/// Thin `MacBackendIo` adapter routing 802.11 Data frames into independent
/// Mesh/STA (`q_mesh`) and SoftAP (`q_ap`) rings while Management and Control
/// frames bypass directly to reserved high-priority hardware slot 0.
struct QueuedBackendIo<'a, IO: MacBackendIo> {
    inner: &'a mut IO,
    q_mesh: &'a mut TxSwQueue,
    q_ap: &'a mut TxSwQueue,
    sleep_tbl: ApClientSleepTable,
    now_us: i64,
}

impl<'a, IO: MacBackendIo> QueuedBackendIo<'a, IO> {
    #[inline]
    fn new(
        inner: &'a mut IO,
        q_mesh: &'a mut TxSwQueue,
        q_ap: &'a mut TxSwQueue,
        sleep_tbl: ApClientSleepTable,
        now_us: i64,
    ) -> Self {
        Self {
            inner,
            q_mesh,
            q_ap,
            sleep_tbl,
            now_us,
        }
    }
}

impl<'a, IO: MacBackendIo> MacBackendIo for QueuedBackendIo<'a, IO> {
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
        if req.payload.is_empty()
            || (req.payload[0] & 0x0c) != 0x08
            || req.payload.len() > TX_SW_MAX_FRAME_LEN
        {
            return self.inner.tx_80211(req);
        }
        let is_ap_data = self.sleep_tbl.active
            && req.payload.len() >= 16
            && req.payload[10..16] == self.sleep_tbl.ap_mac;

        if is_ap_data {
            self.q_ap
                .drain_ap(&self.sleep_tbl, self.now_us, self.inner);
            let ra: MacAddr = [
                req.payload[4],
                req.payload[5],
                req.payload[6],
                req.payload[7],
                req.payload[8],
                req.payload[9],
            ];
            if self.sleep_tbl.is_sleeping(&ra)
                || self.q_ap.has_frames_for_ra(&ra)
                || self.q_ap.has_runnable_ap(&self.sleep_tbl)
            {
                self.q_ap.enqueue(&req, self.now_us)
            } else if self.inner.tx_80211(req).is_ok() {
                Ok(())
            } else {
                self.q_ap.enqueue(&req, self.now_us)
            }
        } else {
            self.q_mesh.drain_fifo(self.inner);
            if self.q_mesh.is_empty() {
                if self.inner.tx_80211(req).is_ok() {
                    Ok(())
                } else {
                    self.q_mesh.enqueue(&req, self.now_us)
                }
            } else {
                self.q_mesh.enqueue(&req, self.now_us)
            }
        }
    }
    #[inline]
    fn tx_80211_ampdu_single(&mut self, req: TxFrameRequest<'_>) -> Result<(), ()> {
        if req.payload.is_empty()
            || (req.payload[0] & 0x0c) != 0x08
            || req.payload.len() > TX_SW_MAX_FRAME_LEN
        {
            return self.inner.tx_80211(req);
        }
        let is_ap_data = self.sleep_tbl.active
            && req.payload.len() >= 16
            && req.payload[10..16] == self.sleep_tbl.ap_mac;

        if is_ap_data {
            self.q_ap
                .drain_ap(&self.sleep_tbl, self.now_us, self.inner);
            let ra: MacAddr = [
                req.payload[4],
                req.payload[5],
                req.payload[6],
                req.payload[7],
                req.payload[8],
                req.payload[9],
            ];
            if self.sleep_tbl.is_sleeping(&ra)
                || self.q_ap.has_frames_for_ra(&ra)
                || self.q_ap.has_runnable_ap(&self.sleep_tbl)
            {
                return Err(());
            }
            self.inner.tx_80211(req)
        } else {
            self.q_mesh.drain_fifo(self.inner);
            if !self.q_mesh.is_empty() {
                return Err(());
            }
            self.inner.tx_80211(req)
        }
    }
    #[inline]
    fn tx_80211_ps_poll(&mut self, req: TxFrameRequest<'_>) -> Result<(), ()> {
        self.inner.tx_80211(req)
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
        if requests.is_empty() {
            return Err(());
        }
        let first = &requests[0].payload;
        let is_ap_data = self.sleep_tbl.active
            && first.len() >= 16
            && first[10..16] == self.sleep_tbl.ap_mac;

        if is_ap_data {
            self.q_ap
                .drain_ap(&self.sleep_tbl, self.now_us, self.inner);
            let ra: MacAddr = [first[4], first[5], first[6], first[7], first[8], first[9]];
            if self.sleep_tbl.is_sleeping(&ra)
                || self.q_ap.has_frames_for_ra(&ra)
                || self.q_ap.has_runnable_ap(&self.sleep_tbl)
            {
                // Keep 8-subframe A-MPDU batches intact inside `TxAmpduCollector` across
                // `PM=1` sleep and transient `q_ap` drain rather than stripping
                // `RS_TX_FLAG_AMPDU` and poisoning `q_ap` into permanent single-MPDUs.
                return Err(());
            }
            self.inner
                .tx_ampdu_batch(requests, tid, flags, crypto_key_slot, rate, tx_ctx)
        } else {
            self.q_mesh.drain_fifo(self.inner);
            if !self.q_mesh.is_empty() {
                return Err(());
            }
            self.inner
                .tx_ampdu_batch(requests, tid, flags, crypto_key_slot, rate, tx_ctx)
        }
    }
    #[inline]
    fn rx_to_netif(
        &mut self,
        iface: sys::rs_mac_interface_type_t,
        eth_frame: &[u8],
    ) -> Result<(), ()> {
        self.inner.rx_to_netif(iface, eth_frame)
    }
    #[inline]
    fn has_queued_tx_for_ra(&self, ra: &MacAddr) -> bool {
        self.q_ap.has_frames_for_ra(ra) || self.q_mesh.has_frames_for_ra(ra)
    }
    #[inline]
    fn is_peer_sleeping(&self, peer_mac: &MacAddr) -> bool {
        self.sleep_tbl.is_sleeping(peer_mac)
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

#[cfg(all(feature = "standalone-panic", not(test), any(target_arch = "xtensa", target_os = "none")))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    ffi::log_msg(1, "rust_mac", "fatal panic in 802.11 Rust MAC");
    loop {}
}

/// C-ABI scan/AP info record exposed to `components/esp_wifi` (`M5`).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct rs_wifi_scan_record_t {
    pub bssid: [u8; 6],
    pub ssid: [u8; 33],
    pub channel: u8,
    pub second_chan: u8,
    pub rssi: i8,
    pub authmode: u32,
    pub ht_capable: u8,
    pub ht40_capable: u8,
}

impl rs_wifi_scan_record_t {
    pub const fn empty() -> Self {
        Self {
            bssid: ZERO_MAC,
            ssid: [0; 33],
            channel: 0,
            second_chan: 0,
            rssi: -127,
            authmode: 0,
            ht_capable: 0,
            ht40_capable: 0,
        }
    }

    const fn zeroed() -> Self {
        Self {
            bssid: ZERO_MAC,
            ssid: [0; 33],
            channel: 0,
            second_chan: 0,
            rssi: 0,
            authmode: 0,
            ht_capable: 0,
            ht40_capable: 0,
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
struct MacQuerySnapshot {
    channel: u8,
    bw: u8,
    sta_connected: u8,
    sta_rssi: i8,
    sta_ap: rs_wifi_scan_record_t,
    scan_count: u16,
    scan_records: [rs_wifi_scan_record_t; STA_MAX_SCAN_RESULTS],
    ap_sta_count: u8,
    ap_sta_macs: [[u8; 6]; MAX_AP_CLIENTS],
    ap_sta_rssis: [i8; MAX_AP_CLIENTS],
}

impl MacQuerySnapshot {
    const fn zeroed() -> Self {
        const ZERO_REC: rs_wifi_scan_record_t = rs_wifi_scan_record_t::zeroed();
        Self {
            channel: 0,
            bw: 0,
            sta_connected: 0,
            sta_rssi: 0,
            sta_ap: ZERO_REC,
            scan_count: 0,
            scan_records: [ZERO_REC; STA_MAX_SCAN_RESULTS],
            ap_sta_count: 0,
            ap_sta_macs: [ZERO_MAC; MAX_AP_CLIENTS],
            ap_sta_rssis: [0; MAX_AP_CLIENTS],
        }
    }
}

struct SnapshotCell {
    seq: AtomicU32,
    data: UnsafeCell<MacQuerySnapshot>,
}

unsafe impl Sync for SnapshotCell {}

// All-zero initial value places QUERY_SNAPSHOT in `.bss` (zero flash overhead).
static QUERY_SNAPSHOT: SnapshotCell = SnapshotCell {
    seq: AtomicU32::new(0),
    data: UnsafeCell::new(MacQuerySnapshot::zeroed()),
};

// On classic ESP32 and host builds, keep `STATIC_MAC_RUNTIME` in `.dram0.bss` (zero flash overhead).
// On ESP32-S3, `rust_mac_task()` allocates it in optional 8 MB Octal PSRAM (falling back to
// internal DRAM when PSRAM is absent), freeing ~112 KiB of precious internal DRAM for BLE/SDR.
#[cfg(not(all(
    openmac_target_esp32s3,
    any(target_arch = "xtensa", target_os = "none")
)))]
#[cfg_attr(not(test), allow(dead_code))]
static mut STATIC_MAC_RUNTIME: MaybeUninit<MacRuntime<HardwareBackendIo>> = MaybeUninit::uninit();

fn scan_result_to_record(r: &sta::ScanResult) -> rs_wifi_scan_record_t {
    let mut rec = rs_wifi_scan_record_t::empty();
    rec.bssid = r.bssid;
    let slen = (r.ssid_len as usize).min(32);
    rec.ssid[..slen].copy_from_slice(&r.ssid[..slen]);
    rec.ssid[slen] = 0;
    rec.channel = r.channel;
    rec.second_chan = match r.secondary_channel {
        frame::SecondaryChanOffset::Above => 1,
        frame::SecondaryChanOffset::Below => 2,
        frame::SecondaryChanOffset::None => 0,
    };
    rec.rssi = r.rssi;
    rec.authmode = auth_mode_to_idf(r.authmode);
    rec.ht_capable = u8::from(r.ht_capable);
    rec.ht40_capable = u8::from(r.ht40_capable);
    rec
}

#[inline(never)]
fn publish_snapshot<IO: MacBackendIo>(rt: &MacRuntime<IO>) {
    let s1 = QUERY_SNAPSHOT.seq.load(Ordering::Relaxed);
    QUERY_SNAPSHOT
        .seq
        .store(s1.wrapping_add(1) | 1, Ordering::Relaxed);
    core::sync::atomic::fence(Ordering::Release);

    unsafe {
        let snap = &mut *QUERY_SNAPSHOT.data.get();
        snap.channel = match rt.cfg.mode {
            OperatingMode::Mesh | OperatingMode::MeshAp => rt
                .mesh()
                .map_or(rt.cfg.channel, |m| m.peering.cfg.channel),
            OperatingMode::Sta | OperatingMode::ApSta => {
                if let Some(sta) = rt.sta() {
                    if sta.state == StaState::Connected || sta.is_scanning() {
                        sta.active_channel
                    } else {
                        rt.cfg.channel
                    }
                } else {
                    rt.cfg.channel
                }
            }
            OperatingMode::Ap => rt.ap().map_or(rt.cfg.channel, |a| a.cfg.channel),
        };
        let bw = match rt.cfg.mode {
            OperatingMode::Mesh | OperatingMode::MeshAp => rt
                .mesh()
                .map_or(rt.cfg.bandwidth, |m| m.peering.cfg.bandwidth),
            OperatingMode::Sta | OperatingMode::ApSta => {
                rt.sta().map_or(rt.cfg.bandwidth, |s| s.active_bw)
            }
            OperatingMode::Ap => rt.ap().map_or(rt.cfg.bandwidth, |a| a.cfg.bandwidth),
        };
        snap.bw = match bw {
            ChannelBandwidth::Bw20 => 0,
            ChannelBandwidth::Bw40Above => 1,
            ChannelBandwidth::Bw40Below => 2,
        };

        if let Some(sta) = rt.sta() {
            if let Some(ap_info) = sta.ap_info() {
                snap.sta_connected = 1;
                snap.sta_rssi = sta.rssi();
                snap.sta_ap = scan_result_to_record(ap_info);
            } else {
                snap.sta_connected = 0;
                snap.sta_rssi = -127;
                snap.sta_ap = rs_wifi_scan_record_t::empty();
            }

            let results = sta.scan_results();
            let cnt = results.len().min(STA_MAX_SCAN_RESULTS);
            snap.scan_count = cnt as u16;
            for (i, r) in results.iter().take(cnt).enumerate() {
                snap.scan_records[i] = scan_result_to_record(r);
            }
        } else {
            snap.sta_connected = 0;
            snap.sta_rssi = -127;
            snap.sta_ap = rs_wifi_scan_record_t::empty();
            snap.scan_count = 0;
        }

        let mut ap_cnt = 0usize;
        if let Some(ap) = rt.ap() {
            for c in &ap.clients {
                if c.in_use && c.state == ap::ApClientState::Authorized && ap_cnt < MAX_AP_CLIENTS {
                    snap.ap_sta_macs[ap_cnt] = c.mac;
                    snap.ap_sta_rssis[ap_cnt] = c.last_rssi;
                    ap_cnt += 1;
                }
            }
        }
        snap.ap_sta_count = ap_cnt as u8;
    }

    QUERY_SNAPSHOT
        .seq
        .store(s1.wrapping_add(2) & !1, Ordering::Release);
}

#[inline]
fn read_snapshot_with<R>(mut f: impl FnMut(*const MacQuerySnapshot) -> R) -> R {
    loop {
        let s1 = QUERY_SNAPSHOT.seq.load(Ordering::Acquire);
        if (s1 & 1) != 0 {
            core::hint::spin_loop();
            continue;
        }
        let res = f(QUERY_SNAPSHOT.data.get() as *const MacQuerySnapshot);
        core::sync::atomic::fence(Ordering::Acquire);
        let s2 = QUERY_SNAPSHOT.seq.load(Ordering::Relaxed);
        if s1 == s2 {
            return res;
        }
    }
}

#[no_mangle]
pub extern "C" fn rs_mac_get_scan_ap_num() -> u16 {
    read_snapshot_with(|s| unsafe { core::ptr::read_volatile(core::ptr::addr_of!((*s).scan_count)) })
}

#[no_mangle]
pub unsafe extern "C" fn rs_mac_get_scan_records(
    out_records: *mut rs_wifi_scan_record_t,
    max_count: u16,
) -> u16 {
    if out_records.is_null() || max_count == 0 {
        return 0;
    }
    read_snapshot_with(|s| {
        let cnt = core::ptr::read_volatile(core::ptr::addr_of!((*s).scan_count));
        let n = (cnt as usize)
            .min(max_count as usize)
            .min((*s).scan_records.len());
        for i in 0..n {
            let rec = core::ptr::read_volatile(core::ptr::addr_of!((*s).scan_records[i]));
            core::ptr::write(out_records.add(i), rec);
        }
        n as u16
    })
}

#[no_mangle]
pub unsafe extern "C" fn rs_mac_sta_get_ap_info(out_record: *mut rs_wifi_scan_record_t) -> bool {
    if out_record.is_null() {
        return false;
    }
    read_snapshot_with(|s| {
        if core::ptr::read_volatile(core::ptr::addr_of!((*s).sta_connected)) == 0 {
            return false;
        }
        let rec = core::ptr::read_volatile(core::ptr::addr_of!((*s).sta_ap));
        core::ptr::write(out_record, rec);
        true
    })
}

#[no_mangle]
pub unsafe extern "C" fn rs_mac_sta_get_rssi(out_rssi: *mut i8) -> bool {
    if out_rssi.is_null() {
        return false;
    }
    let (conn, rssi) = read_snapshot_with(|s| {
        (
            core::ptr::read_volatile(core::ptr::addr_of!((*s).sta_connected)),
            core::ptr::read_volatile(core::ptr::addr_of!((*s).sta_rssi)),
        )
    });
    if conn == 0 {
        return false;
    }
    *out_rssi = rssi;
    true
}

#[no_mangle]
pub unsafe extern "C" fn rs_mac_get_channel(
    out_primary: *mut u8,
    out_bw: *mut sys::rs_chan_bw_t,
) -> bool {
    let (ch, bw) = read_snapshot_with(|s| {
        (
            core::ptr::read_volatile(core::ptr::addr_of!((*s).channel)),
            core::ptr::read_volatile(core::ptr::addr_of!((*s).bw)),
        )
    });
    if !out_primary.is_null() {
        *out_primary = ch;
    }
    if !out_bw.is_null() {
        *out_bw = match bw {
            1 => sys::rs_chan_bw_t::RS_BW_40_ABOVE,
            2 => sys::rs_chan_bw_t::RS_BW_40_BELOW,
            _ => sys::rs_chan_bw_t::RS_BW_20,
        };
    }
    true
}

#[no_mangle]
pub extern "C" fn rs_mac_ap_get_sta_count() -> u8 {
    read_snapshot_with(|s| unsafe {
        core::ptr::read_volatile(core::ptr::addr_of!((*s).ap_sta_count))
    })
}

#[no_mangle]
pub unsafe extern "C" fn rs_mac_ap_get_sta_mac(
    idx: u8,
    out_mac: *mut u8,
    out_rssi: *mut i8,
) -> bool {
    if out_mac.is_null() {
        return false;
    }
    let (cnt, mac, rssi) = read_snapshot_with(|s| {
        let cnt = core::ptr::read_volatile(core::ptr::addr_of!((*s).ap_sta_count))
            .min((*s).ap_sta_macs.len().min((*s).ap_sta_rssis.len()) as u8);
        if idx >= cnt {
            (cnt, ZERO_MAC, 0i8)
        } else {
            (
                cnt,
                core::ptr::read_volatile(core::ptr::addr_of!((*s).ap_sta_macs[idx as usize])),
                core::ptr::read_volatile(core::ptr::addr_of!((*s).ap_sta_rssis[idx as usize])),
            )
        }
    });
    if idx >= cnt {
        return false;
    }
    core::ptr::copy_nonoverlapping(mac.as_ptr(), out_mac, 6);
    if !out_rssi.is_null() {
        *out_rssi = rssi;
    }
    true
}

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ActiveKind {
    Uninit = 0,
    Mesh = 1,
    Infra = 2,
    MeshAp = 3,
}

#[repr(C)]
pub struct InfraStack<IO: MacBackendIo> {
    pub sta: StaCore<IO>,
    pub ap: ApCore<IO>,
    pub rates: PeerRateTable,
    pub ba: BaSessionTable,
    pub ampdu_tx: TxAmpduCollector,
    pub ba_scratch: BaRxScratch,
}

/// Mutually-exclusive storage for the two MAC stack variants.
///
/// # Safety (invariant contract)
///
/// This union is only sound while **both** of the following hold:
///
/// 1. `MeshNode<IO>` and `InfraStack<IO>` are Drop-free, zero-heap PODs that
///    are valid initialised from all-zero bytes (fixed-array state machines,
///    no `Vec`/`Box`/`Drop` impls — both types are `#![no_std]` with fixed
///    arrays only).
/// 2. Every access goes through [`MacRuntime::mesh`]/`mesh_mut`/`infra`/
///    `infra_mut`, which gate on the `kind` discriminant being set
///    *alongside* the zero-initialisation in `zero_storage_as_mesh`/
///    `zero_storage_as_infra`.
///
/// Adding a field with a `Drop` impl, a heap pointer, or a non-zero
/// initialisation invariant to either stack type silently breaks this union
/// (the compiler cannot check it). If that ever becomes necessary, replace
/// the raw zero-init with `MaybeUninit::<T>::zeroed()` plus a per-type
/// `from_zeroed()` constructor so the requirement lives next to the type.
#[repr(C)]
union StackStorage<IO: MacBackendIo> {
    uninit: (),
    mesh: ManuallyDrop<MeshNode<IO>>,
    infra: ManuallyDrop<InfraStack<IO>>,
    mesh_ap: ManuallyDrop<MeshApStack<IO>>,
}

/// Zero-overhead storage wrapper: inline `#[repr(transparent)]` union on Xtensa /
/// bare-metal firmware (zero `std`, zero `Drop`, allocated in PSRAM / `.bss`), and
/// heap-zeroed `Box<StackStorage<IO>>` on host `std` builds so `Box::new(MacRuntime::empty())`
/// never materialises a ~600 KiB rvalue on 2 MiB host test worker thread stacks.
#[cfg(any(target_arch = "xtensa", target_os = "none"))]
#[repr(transparent)]
struct RuntimeStorage<IO: MacBackendIo>(StackStorage<IO>);

#[cfg(any(target_arch = "xtensa", target_os = "none"))]
impl<IO: MacBackendIo> RuntimeStorage<IO> {
    #[inline(always)]
    const fn empty() -> Self {
        Self(StackStorage { uninit: () })
    }

    #[inline(always)]
    fn get(&self) -> &StackStorage<IO> {
        &self.0
    }

    #[inline(always)]
    fn get_mut(&mut self) -> &mut StackStorage<IO> {
        &mut self.0
    }

    #[inline(always)]
    fn zero_init(&mut self) -> &mut StackStorage<IO> {
        unsafe {
            core::ptr::write_bytes(&mut self.0 as *mut StackStorage<IO>, 0, 1);
        }
        &mut self.0
    }
}

#[cfg(not(any(target_arch = "xtensa", target_os = "none")))]
struct RuntimeStorage<IO: MacBackendIo>(Option<std::boxed::Box<StackStorage<IO>>>);

#[cfg(not(any(target_arch = "xtensa", target_os = "none")))]
impl<IO: MacBackendIo> RuntimeStorage<IO> {
    #[inline(always)]
    const fn empty() -> Self {
        Self(None)
    }

    #[inline(always)]
    fn get(&self) -> &StackStorage<IO> {
        self.0
            .as_deref()
            .expect("StackStorage accessed while ActiveKind::Uninit")
    }

    #[inline(always)]
    fn get_mut(&mut self) -> &mut StackStorage<IO> {
        self.0
            .as_deref_mut()
            .expect("StackStorage accessed while ActiveKind::Uninit")
    }

    fn zero_init(&mut self) -> &mut StackStorage<IO> {
        if let Some(ref mut b) = self.0 {
            unsafe {
                core::ptr::write_bytes(b.as_mut() as *mut StackStorage<IO>, 0, 1);
            }
            b.as_mut()
        } else {
            let layout = std::alloc::Layout::new::<StackStorage<IO>>();
            let ptr = unsafe { std::alloc::alloc_zeroed(layout) as *mut StackStorage<IO> };
            if ptr.is_null() {
                std::alloc::handle_alloc_error(layout);
            }
            let boxed = unsafe { std::boxed::Box::from_raw(ptr) };
            self.0.insert(boxed)
        }
    }
}

/// Reinterprets `&mut StackStorage<A>` as `&mut StackStorage<B>` when `A` and `B`
/// are both `MacBackendIo` implementations. Every stack variant (`MeshNode`, `StaCore`,
/// `ApCore`, `InfraStack`, `MeshApStack`) depends on `IO` solely via zero-sized
/// `PhantomData<IO>`, verified at compile time below.
#[inline(always)]
unsafe fn cast_storage_io<'s, A: MacBackendIo, B: MacBackendIo>(
    storage: &'s mut StackStorage<A>,
) -> &'s mut StackStorage<B> {
    const {
        assert!(core::mem::size_of::<StackStorage<A>>() == core::mem::size_of::<StackStorage<B>>());
        assert!(
            core::mem::align_of::<StackStorage<A>>() == core::mem::align_of::<StackStorage<B>>()
        );
        assert!(
            core::mem::offset_of!(MeshNode<A>, peering)
                == core::mem::offset_of!(MeshNode<B>, peering)
        );
        assert!(
            core::mem::offset_of!(MeshNode<A>, hwmp) == core::mem::offset_of!(MeshNode<B>, hwmp)
        );
        assert!(core::mem::offset_of!(MeshNode<A>, fwd) == core::mem::offset_of!(MeshNode<B>, fwd));
        assert!(
            core::mem::offset_of!(MeshNode<A>, rates) == core::mem::offset_of!(MeshNode<B>, rates)
        );
        assert!(core::mem::offset_of!(MeshNode<A>, ba) == core::mem::offset_of!(MeshNode<B>, ba));
        assert!(
            core::mem::offset_of!(MeshNode<A>, ampdu_tx)
                == core::mem::offset_of!(MeshNode<B>, ampdu_tx)
        );
        assert!(
            core::mem::offset_of!(InfraStack<A>, sta) == core::mem::offset_of!(InfraStack<B>, sta)
        );
        assert!(
            core::mem::offset_of!(InfraStack<A>, ap) == core::mem::offset_of!(InfraStack<B>, ap)
        );
        assert!(
            core::mem::offset_of!(MeshApStack<A>, mesh)
                == core::mem::offset_of!(MeshApStack<B>, mesh)
        );
        assert!(
            core::mem::offset_of!(MeshApStack<A>, ap) == core::mem::offset_of!(MeshApStack<B>, ap)
        );
        assert!(
            core::mem::offset_of!(MeshApStack<A>, cap)
                == core::mem::offset_of!(MeshApStack<B>, cap)
        );
    }
    &mut *(storage as *mut StackStorage<A> as *mut StackStorage<B>)
}

/// Top-level multi-mode 802.11 MAC runtime supporting Mesh, STA, AP, and AP+STA concurrency.
/// `MeshNode` and `InfraStack` share mutually exclusive union storage so `esp32` DRAM is minimised.
pub struct MacRuntime<IO: MacBackendIo> {
    pub cfg: OpenMacConfig,
    pub started: bool,
    pub sta_mac: MacAddr,
    pub ap_mac: MacAddr,
    pub mesh_mac: MacAddr,
    pub tx_sw_q_mesh: TxSwQueue,
    pub tx_sw_q_ap: TxSwQueue,
    last_ap_synced_ch: u8,
    kind: ActiveKind,
    storage: RuntimeStorage<IO>,
}

impl<IO: MacBackendIo> MacRuntime<IO> {
    pub const fn empty() -> Self {
        Self {
            cfg: OpenMacConfig {
                mode: OperatingMode::Mesh,
                channel: 1,
                bandwidth: ChannelBandwidth::Bw20,
                ht_enabled: true,
                ampdu_enabled: true,
                hw_crypto_enabled: true,
                sta_ssid: [0; 32],
                sta_ssid_len: 0,
                sta_passphrase: [0; 64],
                sta_passphrase_len: 0,
                sta_bssid: ZERO_MAC,
                sta_bssid_set: false,
                sta_auth_mode: types::AuthMode::Open,
                sta_pmf_capable: true,
                sta_pmf_required: false,
                sta_auto_connect: false,
                ap_ssid: [0; 32],
                ap_ssid_len: 0,
                ap_passphrase: [0; 64],
                ap_passphrase_len: 0,
                ap_auth_mode: types::AuthMode::Open,
                ap_beacon_interval_tu: 100,
                ap_max_connections: 8,
                ap_ssid_hidden: false,
                mesh_id: [0; 32],
                mesh_id_len: 0,
                mesh_passphrase: [0; 64],
                mesh_passphrase_len: 0,
                mesh_sae_enable: true,
                mesh_h2e_enable: true,
                mesh_pmf_enable: true,
                mesh_beacon_interval_tu: 100,
                mesh_is_root: false,
            },
            started: false,
            sta_mac: ZERO_MAC,
            ap_mac: ZERO_MAC,
            mesh_mac: ZERO_MAC,
            tx_sw_q_mesh: TxSwQueue::empty(),
            tx_sw_q_ap: TxSwQueue::empty(),
            last_ap_synced_ch: 1,
            kind: ActiveKind::Uninit,
            storage: RuntimeStorage::empty(),
        }
    }

    #[inline]
    fn build_ap_sleep_table(&self) -> ApClientSleepTable {
        let Some(ap) = self.ap() else {
            return ApClientSleepTable::inactive();
        };
        if !ap.active {
            return ApClientSleepTable::inactive();
        }
        let mut tbl = ApClientSleepTable {
            active: true,
            ap_mac: ap.cfg.own_mac,
            auth_macs: [ZERO_MAC; MAX_AP_CLIENTS],
            sleeping_mask: 0,
        };
        for (i, c) in ap.clients.iter().enumerate() {
            if c.in_use
                && matches!(
                    c.state,
                    ap::ApClientState::Associated | ap::ApClientState::Authorized
                )
            {
                tbl.auth_macs[i] = c.mac;
                if c.ps_mode {
                    tbl.sleeping_mask |= 1u8 << i;
                }
            }
        }
        tbl
    }

    #[inline]
    fn sync_ap_external_tim_mask(&mut self, sleep_tbl: &ApClientSleepTable) {
        let mut mask = self.tx_sw_q_ap.ap_tim_mask(sleep_tbl);
        if sleep_tbl.active {
            match self.kind {
                ActiveKind::Infra => unsafe {
                    let infra = &mut *self.storage.get_mut().infra;
                    for (idx, mac) in sleep_tbl.auth_macs.iter().enumerate() {
                        if *mac != ZERO_MAC && infra.ampdu_tx.has_queued_for_peer(mac) {
                            mask |= 1u8 << idx;
                        }
                    }
                    infra.ap.external_tim_mask = mask;
                },
                ActiveKind::MeshAp => unsafe {
                    let ma = &mut *self.storage.get_mut().mesh_ap;
                    for (idx, mac) in sleep_tbl.auth_macs.iter().enumerate() {
                        if *mac != ZERO_MAC && ma.ap_ampdu_tx.has_queued_for_peer(mac) {
                            mask |= 1u8 << idx;
                        }
                    }
                    ma.ap.external_tim_mask = mask;
                },
                _ => {}
            }
        } else {
            match self.kind {
                ActiveKind::Infra => unsafe {
                    (*self.storage.get_mut().infra).ap.external_tim_mask = 0;
                },
                ActiveKind::MeshAp => unsafe {
                    (*self.storage.get_mut().mesh_ap).ap.external_tim_mask = 0;
                },
                _ => {}
            }
        }
    }

    /// Fairly drains runnable frames from `tx_sw_q_mesh` and `tx_sw_q_ap` (1:1 round-robin)
    /// into available hardware TX slots while leaving sleeping SoftAP clients parked.
    fn drain_tx_queues(&mut self, now_us: i64, io: &mut IO) {
        let sleep_tbl = self.build_ap_sleep_table();
        // Sweep any expired or disconnected entries from `tx_sw_q_ap` even when HW slots are busy.
        if !self.tx_sw_q_ap.is_empty() {
            let mut off = 0usize;
            while off < self.tx_sw_q_ap.span {
                let idx = (self.tx_sw_q_ap.head + off) % TX_SW_QUEUE_SLOTS;
                if self.tx_sw_q_ap.slots[idx].len > 0 {
                    let ra = TxSwQueue::slot_ra(&self.tx_sw_q_ap.slots[idx]);
                    let expired = now_us.saturating_sub(self.tx_sw_q_ap.slots[idx].queued_us)
                        > ap::PS_QUEUE_EXPIRE_US;
                    if expired || sleep_tbl.is_disconnected_unicast(&ra) {
                        self.tx_sw_q_ap.slots[idx].len = 0;
                        self.tx_sw_q_ap.count = self.tx_sw_q_ap.count.saturating_sub(1);
                    }
                }
                off += 1;
            }
            self.tx_sw_q_ap.trim_ends();
        }

        loop {
            let m = self.tx_sw_q_mesh.drain_one_fifo(io);
            let a = self.tx_sw_q_ap.drain_one_ap(&sleep_tbl, now_us, io);
            if !m && !a {
                break;
            }
        }
        self.sync_ap_external_tim_mask(&sleep_tbl);
    }

    /// Flushes queued A-MPDU TX subframes and drains the software TX FIFOs into
    /// any available hardware TX slots.
    pub fn flush_tx_aggregation(&mut self, io: &mut IO) {
        let now_us = io.now_us();
        self.drain_tx_queues(now_us, io);
        if self.kind == ActiveKind::Uninit {
            return;
        }
        let sleep_tbl = self.build_ap_sleep_table();
        {
            let mut qio = QueuedBackendIo::new(
                io,
                &mut self.tx_sw_q_mesh,
                &mut self.tx_sw_q_ap,
                sleep_tbl,
                now_us,
            );
            let st: &mut StackStorage<QueuedBackendIo<'_, IO>> =
                unsafe { cast_storage_io(self.storage.get_mut()) };
            match self.kind {
                ActiveKind::Mesh => unsafe {
                    let _ = (*st.mesh).ampdu_tx.flush_all(&mut qio);
                },
                ActiveKind::Infra => unsafe {
                    let _ = (*st.infra).ampdu_tx.flush_all(&mut qio);
                },
                ActiveKind::MeshAp => unsafe {
                    let _ = (*st.mesh_ap).mesh.ampdu_tx.flush_all(&mut qio);
                    let _ = (*st.mesh_ap).ap_ampdu_tx.flush_all(&mut qio);
                },
                _ => {}
            }
        }
        self.drain_tx_queues(now_us, io);
    }

    #[inline]
    pub fn tx_pending(&self) -> bool {
        if !self.tx_sw_q_mesh.is_empty() {
            return true;
        }
        let sleep_tbl = self.build_ap_sleep_table();
        if !self.tx_sw_q_ap.is_empty() && self.tx_sw_q_ap.has_runnable_ap(&sleep_tbl) {
            return true;
        }
        if self.ap().is_some_and(|ap| ap.has_awake_ps_pending()) {
            return true;
        }
        match self.kind {
            ActiveKind::Mesh => self
                .mesh()
                .is_some_and(|m| m.ampdu_tx.total_queued() > 0 || m.fwd.has_tx_backlog()),
            ActiveKind::Infra => self.infra().is_some_and(|i| {
                i.ampdu_tx
                    .has_runnable_with(|peer| sleep_tbl.is_sleeping(peer))
            }),
            ActiveKind::MeshAp => self.mesh_ap().is_some_and(|ma| {
                ma.mesh.ampdu_tx.total_queued() > 0
                    || ma.mesh.fwd.has_tx_backlog()
                    || ma
                        .ap_ampdu_tx
                        .has_runnable_with(|peer| sleep_tbl.is_sleeping(peer))
            }),
            _ => false,
        }
    }

    #[inline]
    pub fn mesh_ap(&self) -> Option<&MeshApStack<IO>> {
        if self.kind == ActiveKind::MeshAp {
            Some(unsafe { &*self.storage.get().mesh_ap })
        } else {
            None
        }
    }

    #[inline]
    pub fn mesh_ap_mut(&mut self) -> Option<&mut MeshApStack<IO>> {
        if self.kind == ActiveKind::MeshAp {
            Some(unsafe { &mut *self.storage.get_mut().mesh_ap })
        } else {
            None
        }
    }

    #[inline]
    pub fn mesh(&self) -> Option<&MeshNode<IO>> {
        match self.kind {
            ActiveKind::Mesh => Some(unsafe { &*self.storage.get().mesh }),
            ActiveKind::MeshAp => Some(unsafe { &(*self.storage.get().mesh_ap).mesh }),
            _ => None,
        }
    }

    #[inline]
    pub fn mesh_mut(&mut self) -> Option<&mut MeshNode<IO>> {
        match self.kind {
            ActiveKind::Mesh => Some(unsafe { &mut *self.storage.get_mut().mesh }),
            ActiveKind::MeshAp => Some(unsafe { &mut (*self.storage.get_mut().mesh_ap).mesh }),
            _ => None,
        }
    }

    #[inline]
    pub fn infra(&self) -> Option<&InfraStack<IO>> {
        if self.kind == ActiveKind::Infra {
            Some(unsafe { &*self.storage.get().infra })
        } else {
            None
        }
    }

    #[inline]
    pub fn infra_mut(&mut self) -> Option<&mut InfraStack<IO>> {
        if self.kind == ActiveKind::Infra {
            Some(unsafe { &mut *self.storage.get_mut().infra })
        } else {
            None
        }
    }

    #[inline]
    pub fn sta(&self) -> Option<&StaCore<IO>> {
        self.infra().map(|i| &i.sta)
    }

    #[inline]
    pub fn ap(&self) -> Option<&ApCore<IO>> {
        match self.kind {
            ActiveKind::Infra => Some(unsafe { &(*self.storage.get().infra).ap }),
            ActiveKind::MeshAp => Some(unsafe { &(*self.storage.get().mesh_ap).ap }),
            _ => None,
        }
    }

    #[inline(never)]
    pub fn init(&mut self, cfg: OpenMacConfig, now_us: i64, io: &mut IO) {
        self.cfg = cfg;
        self.started = false;
        self.sta_mac = io.get_iface_mac(sys::rs_mac_interface_type_t::STA_1_MAC_INTERFACE_TYPE);
        self.ap_mac = io.get_iface_mac(sys::rs_mac_interface_type_t::AP_2_MAC_INTERFACE_TYPE);
        self.mesh_mac = io.get_iface_mac(sys::rs_mac_interface_type_t::MESH_1_MAC_INTERFACE_TYPE);
        self.tx_sw_q_mesh.reset();
        self.tx_sw_q_ap.reset();
        self.last_ap_synced_ch = self.cfg.channel.clamp(1, 13);

        io.set_operating_mode(self.cfg.mode);
        self.init_active_mode(now_us, io);
    }

    fn zero_storage_as_mesh(&mut self) -> &mut MeshNode<IO> {
        unsafe {
            // SAFETY: see the `StackStorage` invariant contract — `MeshNode`
            // is a Drop-free POD valid from zeroed bytes, and `kind` is set
            // immediately after the zero-init so no accessor can observe the
            // intermediate state.
            let st = self.storage.zero_init();
            self.kind = ActiveKind::Mesh;
            &mut *st.mesh
        }
    }

    fn zero_storage_as_mesh_ap(&mut self) -> &mut MeshApStack<IO> {
        unsafe {
            // SAFETY: see the `StackStorage` invariant contract — `MeshApStack`
            // is a Drop-free POD valid from zeroed bytes, and `kind` is set
            // immediately after zero-init.
            let st = self.storage.zero_init();
            self.kind = ActiveKind::MeshAp;
            &mut *st.mesh_ap
        }
    }

    fn zero_storage_as_infra(&mut self) -> &mut InfraStack<IO> {
        unsafe {
            // SAFETY: see the `StackStorage` invariant contract — `InfraStack`
            // is a Drop-free POD valid from zeroed bytes, and `kind` is set
            // immediately after the zero-init.
            let st = self.storage.zero_init();
            self.kind = ActiveKind::Infra;
            let infra = &mut *st.infra;
            infra.ba.set_reorder_timeout_us(DEFAULT_REORDER_TIMEOUT_US);
            infra.ba.set_addba_timeout_us(DEFAULT_ADDBA_TIMEOUT_US);
            infra
        }
    }

    fn clear_mesh_ba_sessions(&mut self, io: &mut IO) {
        if let Some(mesh) = self.mesh_mut() {
            for i in 0..MESH_MAX_PEERS {
                if mesh.peering.peers[i].in_use {
                    let mac = mesh.peering.peers[i].mac;
                    mesh.ba.remove_peer(&mac);
                    mesh.rates.remove_peer(&mac);
                    mesh.ampdu_tx.remove_peer(&mac);
                    io.hw_ba_rx_teardown(&mac, 0);
                }
            }
        }
        io.mark_iface_down(sys::rs_mac_interface_type_t::MESH_1_MAC_INTERFACE_TYPE);
    }

    fn init_active_mode(&mut self, now_us: i64, io: &mut IO) {
        let mode = self.cfg.mode;
        let mesh_mac = self.mesh_mac;
        let sta_mac = self.sta_mac;
        let ap_mac = self.ap_mac;

        match mode {
            OperatingMode::Mesh => {
                let mcfg = MeshConfig::from(&self.cfg);
                let mesh = self.zero_storage_as_mesh();
                let _ = mesh.init(mcfg, mesh_mac, now_us, io);
            }
            OperatingMode::MeshAp => {
                let cfg_copy = self.cfg.clone();
                let ma = self.zero_storage_as_mesh_ap();
                ma.init(&cfg_copy, mesh_mac, ap_mac, now_us, io);
            }
            OperatingMode::Sta | OperatingMode::Ap | OperatingMode::ApSta => {
                let scfg = StaConfig::from_runtime(&self.cfg, sta_mac);
                let acfg = ApConfig::from_runtime(&self.cfg, ap_mac, mode == OperatingMode::ApSta);
                let infra = self.zero_storage_as_infra();
                infra.rates.clear();
                match mode {
                    OperatingMode::Sta => infra.sta.init(scfg, now_us, &mut infra.rates),
                    OperatingMode::Ap => infra.ap.init(acfg, now_us, &mut infra.rates),
                    OperatingMode::ApSta => {
                        infra.sta.init(scfg, now_us, &mut infra.rates);
                        infra.ap.init(acfg, now_us, &mut infra.rates);
                    }
                    OperatingMode::Mesh | OperatingMode::MeshAp => {}
                }
            }
        }
    }

    #[inline(never)]
    pub fn start(&mut self, now_us: i64, io: &mut IO) {
        self.started = true;
        let mode = self.cfg.mode;
        io.set_operating_mode(mode);

        match mode {
            OperatingMode::Mesh => {
                let mcfg = MeshConfig::from(&self.cfg);
                let mesh_mac = self.mesh_mac;
                let mesh = if self.kind == ActiveKind::Mesh {
                    unsafe { &mut *self.storage.get_mut().mesh }
                } else {
                    self.zero_storage_as_mesh()
                };
                let _ = mesh.init(mcfg, mesh_mac, now_us, io);
            }
            OperatingMode::MeshAp => {
                let cfg_copy = self.cfg.clone();
                let mesh_mac = self.mesh_mac;
                let ap_mac = self.ap_mac;
                if self.kind != ActiveKind::MeshAp {
                    let ma = self.zero_storage_as_mesh_ap();
                    ma.init(&cfg_copy, mesh_mac, ap_mac, now_us, io);
                }
                if let Some(ma) = self.mesh_ap_mut() {
                    ma.start(&cfg_copy, mesh_mac, now_us, io);
                }
            }
            OperatingMode::Sta => {
                let ch = self.cfg.channel;
                let bw = self.cfg.bandwidth;
                let auto_conn = self.cfg.sta_auto_connect && self.cfg.sta_ssid_len > 0;
                io.change_channel_ex(ch, bw);
                if let Some(infra) = self.infra_mut() {
                    infra.sta.start(now_us, io);
                    if auto_conn {
                        let _ = infra.sta.connect(
                            now_us,
                            io,
                            &mut infra.rates,
                            &mut infra.ba,
                            &mut infra.ampdu_tx,
                        );
                    }
                }
            }
            OperatingMode::Ap => {
                if let Some(infra) = self.infra_mut() {
                    let _ = infra.ap.start(now_us, io, true);
                }
            }
            OperatingMode::ApSta => {
                let ch = self.cfg.channel;
                let bw = self.cfg.bandwidth;
                let auto_conn = self.cfg.sta_auto_connect && self.cfg.sta_ssid_len > 0;
                io.change_channel_ex(ch, bw);
                if let Some(infra) = self.infra_mut() {
                    infra.sta.start(now_us, io);
                    let _ = infra.ap.start(now_us, io, false);
                    if auto_conn {
                        let _ = infra.sta.connect(
                            now_us,
                            io,
                            &mut infra.rates,
                            &mut infra.ba,
                            &mut infra.ampdu_tx,
                        );
                    }
                }
            }
        }
    }

    #[inline(never)]
    pub fn stop(&mut self, now_us: i64, io: &mut IO) {
        if !self.started {
            return;
        }
        self.started = false;
        self.tx_sw_q_mesh.clear();
        self.tx_sw_q_ap.clear();
        match self.cfg.mode {
            OperatingMode::Mesh => {
                self.clear_mesh_ba_sessions(io);
            }
            OperatingMode::MeshAp => {
                if let Some(ma) = self.mesh_ap_mut() {
                    ma.stop(now_us, io);
                }
                self.clear_mesh_ba_sessions(io);
            }
            OperatingMode::Sta => {
                if let Some(infra) = self.infra_mut() {
                    infra.sta.stop(
                        now_us,
                        io,
                        &mut infra.rates,
                        &mut infra.ba,
                        &mut infra.ampdu_tx,
                    );
                }
            }
            OperatingMode::Ap => {
                if let Some(infra) = self.infra_mut() {
                    infra.ap.stop(
                        now_us,
                        io,
                        &mut infra.rates,
                        &mut infra.ba,
                        &mut infra.ampdu_tx,
                    );
                }
            }
            OperatingMode::ApSta => {
                if let Some(infra) = self.infra_mut() {
                    infra.sta.stop(
                        now_us,
                        io,
                        &mut infra.rates,
                        &mut infra.ba,
                        &mut infra.ampdu_tx,
                    );
                    infra.ap.stop(
                        now_us,
                        io,
                        &mut infra.rates,
                        &mut infra.ba,
                        &mut infra.ampdu_tx,
                    );
                }
            }
        }
    }

    #[inline(never)]
    pub fn handle_command(
        &mut self,
        cmd: &MacCommand,
        new_cfg: Option<&OpenMacConfig>,
        now_us: i64,
        io: &mut IO,
    ) {
        match cmd.kind {
            MacCommandKind::None => {}
            MacCommandKind::SetMode => {
                let was_started = self.started;
                if was_started {
                    self.stop(now_us, io);
                }
                self.cfg.mode = cmd.mode;
                io.set_operating_mode(self.cfg.mode);
                self.init_active_mode(now_us, io);
                if was_started {
                    self.start(now_us, io);
                }
            }
            MacCommandKind::Start => {
                self.start(now_us, io);
            }
            MacCommandKind::Stop => {
                self.stop(now_us, io);
            }
            MacCommandKind::StaConnect => {
                if matches!(self.cfg.mode, OperatingMode::Sta | OperatingMode::ApSta) {
                    if let Some(infra) = self.infra_mut() {
                        let _ = infra.sta.connect(
                            now_us,
                            io,
                            &mut infra.rates,
                            &mut infra.ba,
                            &mut infra.ampdu_tx,
                        );
                    }
                }
            }
            MacCommandKind::StaDisconnect => {
                if matches!(self.cfg.mode, OperatingMode::Sta | OperatingMode::ApSta) {
                    let reason = if cmd.reason_code == 0 {
                        sta::WIFI_REASON_DEAUTH_LEAVING
                    } else {
                        cmd.reason_code
                    };
                    if let Some(infra) = self.infra_mut() {
                        infra.sta.disconnect(
                            reason,
                            now_us,
                            io,
                            &mut infra.rates,
                            &mut infra.ba,
                            &mut infra.ampdu_tx,
                        );
                    }
                }
            }
            MacCommandKind::ScanStart => {
                if matches!(self.cfg.mode, OperatingMode::Sta | OperatingMode::ApSta) {
                    let ch = if cmd.channel >= 1 && cmd.channel <= 13 {
                        Some(cmd.channel)
                    } else {
                        None
                    };
                    if let Some(infra) = self.infra_mut() {
                        let _ = infra.sta.start_scan(cmd.active_scan, ch, now_us, io);
                    }
                }
            }
            MacCommandKind::ScanStop => {
                if matches!(self.cfg.mode, OperatingMode::Sta | OperatingMode::ApSta) {
                    if let Some(infra) = self.infra_mut() {
                        infra.sta.stop_scan(io);
                    }
                }
            }
            MacCommandKind::SetChannel => {
                let ch = cmd.channel.clamp(1, 13);
                self.cfg.channel = ch;
                self.cfg.bandwidth = cmd.bw;
                match self.cfg.mode {
                    OperatingMode::Mesh => {
                        if let Some(mesh) = self.mesh_mut() {
                            // Switch immediately (`count = 0`) when unpeered so CLI/runtime
                            // channel changes do not wait 5 TBTTs with zero peers listening.
                            let csa_count = if mesh.peering.estab_count() > 0 { 5 } else { 0 };
                            let _ = mesh.request_channel_switch(ch, cmd.bw, csa_count, now_us, io);
                        }
                    }
                    OperatingMode::MeshAp => {
                        if let Some(ma) = self.mesh_ap_mut() {
                            let csa_count = if ma.mesh.peering.estab_count() > 0 { 5 } else { 0 };
                            let _ =
                                ma.mesh.request_channel_switch(ch, cmd.bw, csa_count, now_us, io);
                            ma.ap.on_channel_changed(ch, cmd.bw, now_us);
                        }
                    }
                    OperatingMode::Sta => {
                        if let Some(infra) = self.infra_mut() {
                            infra.sta.active_channel = ch;
                            infra.sta.active_bw = cmd.bw;
                        }
                        io.change_channel_ex(ch, cmd.bw);
                    }
                    OperatingMode::Ap => {
                        if let Some(infra) = self.infra_mut() {
                            infra.ap.on_channel_changed(ch, cmd.bw, now_us);
                        }
                        io.change_channel_ex(ch, cmd.bw);
                    }
                    OperatingMode::ApSta => {
                        if let Some(infra) = self.infra_mut() {
                            infra.sta.active_channel = ch;
                            infra.sta.active_bw = cmd.bw;
                            infra.ap.on_channel_changed(ch, cmd.bw, now_us);
                        }
                        io.change_channel_ex(ch, cmd.bw);
                    }
                }
            }
            MacCommandKind::DeauthSta => {
                if matches!(self.cfg.mode, OperatingMode::Ap | OperatingMode::ApSta) {
                    let reason = if cmd.reason_code == 0 { 1 } else { cmd.reason_code };
                    if let Some(infra) = self.infra_mut() {
                        let _ = infra.ap.deauth_sta(
                            &cmd.mac,
                            reason,
                            now_us,
                            io,
                            &mut infra.rates,
                            &mut infra.ba,
                            &mut infra.ampdu_tx,
                        );
                    }
                } else if self.cfg.mode == OperatingMode::MeshAp {
                    let reason = if cmd.reason_code == 0 { 1 } else { cmd.reason_code };
                    if let Some(ma) = self.mesh_ap_mut() {
                        let _ = ma.ap.deauth_sta(
                            &cmd.mac,
                            reason,
                            now_us,
                            io,
                            &mut ma.ap_rates,
                            &mut ma.ap_ba,
                            &mut ma.ap_ampdu_tx,
                        );
                    }
                }
            }
            MacCommandKind::UpdateCfg => {
                if let Some(nc) = new_cfg {
                    let prev_mode = self.cfg.mode;
                    self.cfg = nc.clone();
                    if nc.mode != prev_mode {
                        let was_started = self.started;
                        if was_started {
                            self.stop(now_us, io);
                        }
                        io.set_operating_mode(nc.mode);
                        self.init_active_mode(now_us, io);
                        if was_started {
                            self.start(now_us, io);
                        }
                    } else {
                        let mode = self.cfg.mode;
                        let sta_mac = self.sta_mac;
                        let ap_mac = self.ap_mac;
                        let mesh_mac = self.mesh_mac;
                        match mode {
                            OperatingMode::Sta => {
                                let scfg = StaConfig::from_runtime(&self.cfg, sta_mac);
                                if let Some(infra) = self.infra_mut() {
                                    infra.sta.update_config(scfg, &mut infra.rates);
                                }
                            }
                            OperatingMode::Ap => {
                                let acfg = ApConfig::from_runtime(&self.cfg, ap_mac, false);
                                if let Some(infra) = self.infra_mut() {
                                    infra.ap.update_config(acfg, &mut infra.rates);
                                }
                            }
                            OperatingMode::ApSta => {
                                let scfg = StaConfig::from_runtime(&self.cfg, sta_mac);
                                let acfg = ApConfig::from_runtime(&self.cfg, ap_mac, true);
                                if let Some(infra) = self.infra_mut() {
                                    infra.sta.update_config(scfg, &mut infra.rates);
                                    infra.ap.update_config(acfg, &mut infra.rates);
                                }
                            }
                            OperatingMode::Mesh => {
                                let mcfg = MeshConfig::from(&self.cfg);
                                if let Some(mesh) = self.mesh_mut() {
                                    let _ = mesh.init(mcfg, mesh_mac, now_us, io);
                                }
                            }
                            OperatingMode::MeshAp => {
                                let cfg_copy = self.cfg.clone();
                                if let Some(ma) = self.mesh_ap_mut() {
                                    ma.update_config(&cfg_copy, mesh_mac, ap_mac, now_us, io);
                                }
                            }
                        }
                    }
                }
            }
        }
        self.drain_tx_queues(now_us, io);
    }

    fn sync_ap_channel_to_sta(&mut self) {
        if self.cfg.mode == OperatingMode::ApSta {
            if let Some(infra) = self.infra_mut() {
                if infra.ap.active
                    && !infra.sta.is_scanning()
                    && infra.sta.state == StaState::Connected
                    && infra.sta.active_channel != infra.ap.cfg.channel
                {
                    infra.ap.cfg.channel = infra.sta.active_channel;
                    infra.ap.cfg.bandwidth = infra.sta.active_bw;
                    self.last_ap_synced_ch = infra.sta.active_channel;
                }
            }
        }
    }

    #[inline(never)]
    pub fn on_rx_frame(
        &mut self,
        frame: &[u8],
        rx_ctrl: &RxFrameMeta,
        hw_crypto_status: RxCryptoStatus,
        now_us: i64,
        io: &mut IO,
    ) {
        if frame.len() < 16 {
            self.drain_tx_queues(now_us, io);
            return;
        }
        let mode = self.cfg.mode;
        let sta_mac = self.sta_mac;
        let ap_mac = self.ap_mac;
        let kind = self.kind;

        // Synchronise SoftAP power-save transitions and PS-Poll ahead of `ApCore`
        // so pre-encrypted frames parked in `tx_sw_q_ap` always drain strictly BEFORE
        // newly-encrypted `ps_pool` frames (preserving CCMP PN and TCP sequence order).
        let mut sleep_tbl = self.build_ap_sleep_table();
        if sleep_tbl.active && hw_crypto_status != RxCryptoStatus::HwMicErr {
            let fc = u16::from_le_bytes([frame[0], frame[1]]);
            let ftype = ((fc >> 2) & 0x03) as u8;
            let stype = ((fc >> 4) & 0x0f) as u8;
            if ftype == FC_TYPE_CTRL && stype == 10 && frame.len() >= 16 {
                let bssid: MacAddr = [
                    frame[4], frame[5], frame[6], frame[7], frame[8], frame[9],
                ];
                let ta: MacAddr = [
                    frame[10], frame[11], frame[12], frame[13], frame[14], frame[15],
                ];
                if bssid == sleep_tbl.ap_mac && sleep_tbl.find_idx(&ta).is_some() {
                    let ampdu_ps = match self.kind {
                        ActiveKind::Infra => self
                            .infra()
                            .map_or(0, |i| i.ampdu_tx.queued_for_peer(&ta)),
                        ActiveKind::MeshAp => self
                            .mesh_ap()
                            .map_or(0, |ma| ma.ap_ampdu_tx.queued_for_peer(&ta)),
                        _ => 0,
                    };
                    let extra_ps = self.ap().map_or(0, |ap| ap.ps_queued_for_mac(&ta)) + ampdu_ps;
                    match self.tx_sw_q_ap.pop_one_for_ps_poll(&ta, extra_ps, now_us, io) {
                        PsPollQueueResult::Sent | PsPollQueueResult::Backpressured => {
                            match self.kind {
                                ActiveKind::Infra => unsafe {
                                    let infra = &mut *self.storage.get_mut().infra;
                                    infra.ap.note_client_rx_activity(
                                        &ta,
                                        rx_ctrl.rssi,
                                        now_us,
                                        &mut infra.rates,
                                    );
                                },
                                ActiveKind::MeshAp => unsafe {
                                    let ma = &mut *self.storage.get_mut().mesh_ap;
                                    ma.ap.note_client_rx_activity(
                                        &ta,
                                        rx_ctrl.rssi,
                                        now_us,
                                        &mut ma.ap_rates,
                                    );
                                },
                                _ => {}
                            }
                            self.sync_ap_external_tim_mask(&sleep_tbl);
                            return;
                        }
                        PsPollQueueResult::Empty => {}
                    }
                }
            } else if ftype == FC_TYPE_DATA && frame.len() >= 24 {
                let to_ds = (frame[1] & 0x01) != 0;
                let from_ds = (frame[1] & 0x02) != 0;
                if to_ds && !from_ds && frame[4..10] == sleep_tbl.ap_mac {
                    let ta: MacAddr = [
                        frame[10], frame[11], frame[12], frame[13], frame[14], frame[15],
                    ];
                    let new_ps = (frame[1] & 0x10) != 0;
                    sleep_tbl.set_client_sleeping(&ta, new_ps);
                    if !new_ps {
                        // Client just woke (`PM=0`): flush its pre-encrypted `tx_sw_q_ap`
                        // frames first before `ApCore` pops `ps_pool`.
                        self.tx_sw_q_ap.drain_ap(&sleep_tbl, now_us, io);
                    }
                }
            }
        }

        if kind == ActiveKind::Uninit {
            self.drain_tx_queues(now_us, io);
            return;
        }
        let mut need_sync_ap_ch = false;
        {
            let mut qio = QueuedBackendIo::new(
                io,
                &mut self.tx_sw_q_mesh,
                &mut self.tx_sw_q_ap,
                sleep_tbl,
                now_us,
            );
            let st: &mut StackStorage<QueuedBackendIo<'_, IO>> =
                unsafe { cast_storage_io(self.storage.get_mut()) };

            match mode {
                OperatingMode::Mesh => {
                    if kind == ActiveKind::Mesh {
                        unsafe {
                            (*st.mesh).on_rx_frame(
                                frame,
                                rx_ctrl,
                                hw_crypto_status,
                                now_us,
                                &mut qio,
                            );
                        }
                    }
                }
                OperatingMode::MeshAp => {
                    if kind == ActiveKind::MeshAp {
                        unsafe {
                            (*st.mesh_ap).on_rx_frame(
                                frame,
                                rx_ctrl,
                                hw_crypto_status,
                                now_us,
                                &mut qio,
                            );
                        }
                    }
                }
                OperatingMode::Sta => {
                    if kind == ActiveKind::Infra {
                        let infra = unsafe { &mut *st.infra };
                        infra.sta.on_rx_frame_tagged(
                            frame,
                            rx_ctrl,
                            hw_crypto_status,
                            now_us,
                            &mut qio,
                            &mut infra.rates,
                            &mut infra.ba,
                            &mut infra.ampdu_tx,
                            &mut infra.ba_scratch,
                            1,
                        );
                    }
                }
                OperatingMode::Ap => {
                    if kind == ActiveKind::Infra {
                        let infra = unsafe { &mut *st.infra };
                        infra.ap.on_rx_frame_tagged(
                            frame,
                            rx_ctrl,
                            hw_crypto_status,
                            now_us,
                            &mut qio,
                            &mut infra.rates,
                            &mut infra.ba,
                            &mut infra.ampdu_tx,
                            &mut infra.ba_scratch,
                            2,
                        );
                    }
                }
                OperatingMode::ApSta => 'apsta: {
                    let fc = u16::from_le_bytes([frame[0], frame[1]]);
                    let ftype = ((fc >> 2) & 0x03) as u8;
                    if ftype == FC_TYPE_CTRL {
                        let ra: MacAddr = [
                            frame[4], frame[5], frame[6], frame[7], frame[8], frame[9],
                        ];
                        if kind == ActiveKind::Infra {
                            let infra = unsafe { &mut *st.infra };
                            if ra == sta_mac {
                                infra.sta.on_rx_frame_tagged(
                                    frame,
                                    rx_ctrl,
                                    hw_crypto_status,
                                    now_us,
                                    &mut qio,
                                    &mut infra.rates,
                                    &mut infra.ba,
                                    &mut infra.ampdu_tx,
                                    &mut infra.ba_scratch,
                                    1,
                                );
                            } else if ra == ap_mac {
                                infra.ap.on_rx_frame_tagged(
                                    frame,
                                    rx_ctrl,
                                    hw_crypto_status,
                                    now_us,
                                    &mut qio,
                                    &mut infra.rates,
                                    &mut infra.ba,
                                    &mut infra.ampdu_tx,
                                    &mut infra.ba_scratch,
                                    2,
                                );
                            }
                        }
                        break 'apsta;
                    }
                    if frame.len() < 24 {
                        break 'apsta;
                    }
                    let Ok((hdr, _)) = MacHeader::parse(frame) else {
                        break 'apsta;
                    };
                    if ftype == FC_TYPE_DATA {
                        if kind == ActiveKind::Infra {
                            let infra = unsafe { &mut *st.infra };
                            if !hdr.to_ds && hdr.from_ds {
                                infra.sta.on_rx_frame_tagged(
                                    frame,
                                    rx_ctrl,
                                    hw_crypto_status,
                                    now_us,
                                    &mut qio,
                                    &mut infra.rates,
                                    &mut infra.ba,
                                    &mut infra.ampdu_tx,
                                    &mut infra.ba_scratch,
                                    1,
                                );
                            } else if hdr.to_ds && !hdr.from_ds {
                                infra.ap.on_rx_frame_tagged(
                                    frame,
                                    rx_ctrl,
                                    hw_crypto_status,
                                    now_us,
                                    &mut qio,
                                    &mut infra.rates,
                                    &mut infra.ba,
                                    &mut infra.ampdu_tx,
                                    &mut infra.ba_scratch,
                                    2,
                                );
                            }
                        }
                        break 'apsta;
                    }
                    if ftype == FC_TYPE_MGMT {
                        if kind == ActiveKind::Infra {
                            let infra = unsafe { &mut *st.infra };
                            match hdr.subtype {
                                FC_STYPE_BEACON
                                | FC_STYPE_PROBE_RESP
                                | FC_STYPE_ASSOC_RESP
                                | FC_STYPE_REASSOC_RESP => {
                                    infra.sta.on_rx_frame_tagged(
                                        frame,
                                        rx_ctrl,
                                        hw_crypto_status,
                                        now_us,
                                        &mut qio,
                                        &mut infra.rates,
                                        &mut infra.ba,
                                        &mut infra.ampdu_tx,
                                        &mut infra.ba_scratch,
                                        1,
                                    );
                                }
                                FC_STYPE_PROBE_REQ | FC_STYPE_ASSOC_REQ | FC_STYPE_REASSOC_REQ => {
                                    infra.ap.on_rx_frame_tagged(
                                        frame,
                                        rx_ctrl,
                                        hw_crypto_status,
                                        now_us,
                                        &mut qio,
                                        &mut infra.rates,
                                        &mut infra.ba,
                                        &mut infra.ampdu_tx,
                                        &mut infra.ba_scratch,
                                        2,
                                    );
                                }
                                _ => {
                                    if hdr.addr1 == sta_mac || hdr.addr1 == BROADCAST_MAC {
                                        infra.sta.on_rx_frame_tagged(
                                            frame,
                                            rx_ctrl,
                                            hw_crypto_status,
                                            now_us,
                                            &mut qio,
                                            &mut infra.rates,
                                            &mut infra.ba,
                                            &mut infra.ampdu_tx,
                                            &mut infra.ba_scratch,
                                            1,
                                        );
                                    }
                                    if hdr.addr1 == ap_mac {
                                        infra.ap.on_rx_frame_tagged(
                                            frame,
                                            rx_ctrl,
                                            hw_crypto_status,
                                            now_us,
                                            &mut qio,
                                            &mut infra.rates,
                                            &mut infra.ba,
                                            &mut infra.ampdu_tx,
                                            &mut infra.ba_scratch,
                                            2,
                                        );
                                    }
                                }
                            }
                        }
                        need_sync_ap_ch = true;
                    }
                }
            }
        }
        if need_sync_ap_ch {
            self.sync_ap_channel_to_sta();
        }
        self.drain_tx_queues(now_us, io);
    }

    #[inline(never)]
    pub fn on_tx_netif(
        &mut self,
        iface: sys::rs_mac_interface_type_t,
        eth_frame: &[u8],
        now_us: i64,
        io: &mut IO,
    ) -> bool {
        let mode = self.cfg.mode;
        let kind = self.kind;
        let sleep_tbl = self.build_ap_sleep_table();
        if kind == ActiveKind::Uninit {
            return false;
        }
        let ok = {
            let mut qio = QueuedBackendIo::new(
                io,
                &mut self.tx_sw_q_mesh,
                &mut self.tx_sw_q_ap,
                sleep_tbl,
                now_us,
            );
            let st: &mut StackStorage<QueuedBackendIo<'_, IO>> =
                unsafe { cast_storage_io(self.storage.get_mut()) };
            match iface {
                sys::rs_mac_interface_type_t::MESH_1_MAC_INTERFACE_TYPE => {
                    if mode == OperatingMode::Mesh && kind == ActiveKind::Mesh {
                        unsafe { (*st.mesh).on_tx_ethernet(eth_frame, now_us, &mut qio) }
                    } else if mode == OperatingMode::MeshAp && kind == ActiveKind::MeshAp {
                        unsafe { (*st.mesh_ap).on_tx_netif(eth_frame, now_us, &mut qio) }
                    } else {
                        false
                    }
                }
                sys::rs_mac_interface_type_t::STA_1_MAC_INTERFACE_TYPE
                | sys::rs_mac_interface_type_t::STA_2_MAC_INTERFACE_TYPE => {
                    if matches!(mode, OperatingMode::Sta | OperatingMode::ApSta)
                        && kind == ActiveKind::Infra
                    {
                        let infra = unsafe { &mut *st.infra };
                        infra.sta.on_tx_ethernet(
                            eth_frame,
                            now_us,
                            &mut qio,
                            &mut infra.rates,
                            &mut infra.ba,
                            &mut infra.ampdu_tx,
                        )
                    } else {
                        false
                    }
                }
                sys::rs_mac_interface_type_t::AP_1_MAC_INTERFACE_TYPE
                | sys::rs_mac_interface_type_t::AP_2_MAC_INTERFACE_TYPE => {
                    if matches!(mode, OperatingMode::Ap | OperatingMode::ApSta)
                        && kind == ActiveKind::Infra
                    {
                        let infra = unsafe { &mut *st.infra };
                        infra.ap.on_tx_ethernet(
                            eth_frame,
                            now_us,
                            &mut qio,
                            &mut infra.rates,
                            &mut infra.ba,
                            &mut infra.ampdu_tx,
                        )
                    } else if mode == OperatingMode::MeshAp && kind == ActiveKind::MeshAp {
                        unsafe { (*st.mesh_ap).on_tx_netif(eth_frame, now_us, &mut qio) }
                    } else {
                        false
                    }
                }
            }
        };
        self.drain_tx_queues(now_us, io);
        ok
    }

    #[inline(never)]
    pub fn on_tx_status(&mut self, status: &TxOutcome, now_us: i64, io: &mut IO) {
        // TX outcome telemetry: retry pressure and un-acked outcomes explain
        // the arm-to-complete latency seen on the stats lines.
        TX_RETRY_TOTAL.fetch_add(status.retry_count as u32, Ordering::Relaxed);
        if status.retry_count > 0 {
            TX_RETRY_FRAMES.fetch_add(1, Ordering::Relaxed);
        }
        if !status.acked {
            TX_ACK_FAIL.fetch_add(1, Ordering::Relaxed);
        }
        // Immediately refill the hardware TX slot freed by this completion before
        // processing link-metric / Minstrel updates.
        self.drain_tx_queues(now_us, io);
        let mode = self.cfg.mode;
        let kind = self.kind;
        if kind == ActiveKind::Uninit {
            return;
        }
        let sleep_tbl = self.build_ap_sleep_table();
        {
            let mut qio = QueuedBackendIo::new(
                io,
                &mut self.tx_sw_q_mesh,
                &mut self.tx_sw_q_ap,
                sleep_tbl,
                now_us,
            );
            let st: &mut StackStorage<QueuedBackendIo<'_, IO>> =
                unsafe { cast_storage_io(self.storage.get_mut()) };
            match mode {
                OperatingMode::Mesh => {
                    if kind == ActiveKind::Mesh {
                        unsafe { (*st.mesh).on_tx_status(status, now_us, &mut qio) };
                    }
                }
                OperatingMode::MeshAp => {
                    if kind == ActiveKind::MeshAp {
                        unsafe { (*st.mesh_ap).on_tx_status(status, now_us, &mut qio) };
                    }
                }
                OperatingMode::Sta => {
                    if kind == ActiveKind::Infra {
                        let infra = unsafe { &mut *st.infra };
                        infra.sta.on_tx_status(status, now_us, &mut infra.rates);
                        let _ = infra
                            .ampdu_tx
                            .flush_ready_on_tx_complete(now_us, AMPDU_FLUSH_AGE_US, &mut qio);
                    }
                }
                OperatingMode::Ap => {
                    if kind == ActiveKind::Infra {
                        let infra = unsafe { &mut *st.infra };
                        infra.ap.on_tx_status(status, now_us, &mut infra.rates);
                        let _ = infra
                            .ampdu_tx
                            .flush_ready_on_tx_complete(now_us, AMPDU_FLUSH_AGE_US, &mut qio);
                        infra.ap.drain_awake_ps_clients(
                            now_us,
                            &mut qio,
                            &mut infra.rates,
                            &mut infra.ba,
                            &mut infra.ampdu_tx,
                        );
                    }
                }
                OperatingMode::ApSta => {
                    if kind == ActiveKind::Infra {
                        let infra = unsafe { &mut *st.infra };
                        if infra.sta.has_target_ap && status.peer_mac == infra.sta.target_ap.bssid {
                            infra.sta.on_tx_status(status, now_us, &mut infra.rates);
                        } else {
                            infra.ap.on_tx_status(status, now_us, &mut infra.rates);
                        }
                        let _ = infra
                            .ampdu_tx
                            .flush_ready_on_tx_complete(now_us, AMPDU_FLUSH_AGE_US, &mut qio);
                        infra.ap.drain_awake_ps_clients(
                            now_us,
                            &mut qio,
                            &mut infra.rates,
                            &mut infra.ba,
                            &mut infra.ampdu_tx,
                        );
                    }
                }
            }
        }
        self.drain_tx_queues(now_us, io);
    }

    #[inline(never)]
    pub fn tick(&mut self, now_us: i64, io: &mut IO) {
        self.drain_tx_queues(now_us, io);
        let mode = self.cfg.mode;
        let kind = self.kind;
        let sleep_tbl = self.build_ap_sleep_table();
        if mode == OperatingMode::Mesh {
            if kind == ActiveKind::Mesh {
                let mut qio = QueuedBackendIo::new(
                    io,
                    &mut self.tx_sw_q_mesh,
                    &mut self.tx_sw_q_ap,
                    sleep_tbl,
                    now_us,
                );
                let st: &mut StackStorage<QueuedBackendIo<'_, IO>> =
                    unsafe { cast_storage_io(self.storage.get_mut()) };
                unsafe { (*st.mesh).tick(now_us, &mut qio) };
            }
            self.drain_tx_queues(now_us, io);
            return;
        }
        if mode == OperatingMode::MeshAp {
            if kind == ActiveKind::MeshAp {
                let mut qio = QueuedBackendIo::new(
                    io,
                    &mut self.tx_sw_q_mesh,
                    &mut self.tx_sw_q_ap,
                    sleep_tbl,
                    now_us,
                );
                let st: &mut StackStorage<QueuedBackendIo<'_, IO>> =
                    unsafe { cast_storage_io(self.storage.get_mut()) };
                unsafe { (*st.mesh_ap).tick(now_us, &mut qio) };
            }
            self.drain_tx_queues(now_us, io);
            return;
        }

        if kind == ActiveKind::Infra {
            let mut qio = QueuedBackendIo::new(
                io,
                &mut self.tx_sw_q_mesh,
                &mut self.tx_sw_q_ap,
                sleep_tbl,
                now_us,
            );
            let st: &mut StackStorage<QueuedBackendIo<'_, IO>> =
                unsafe { cast_storage_io(self.storage.get_mut()) };
            let infra = unsafe { &mut *st.infra };
            let _ = infra
                .ampdu_tx
                .flush_expired(now_us, AMPDU_FLUSH_AGE_US, &mut qio);
            {
                let mut deferred = [(ZERO_MAC, 0u8, None); ampdu::TX_AMPDU_QUEUE_COUNT];
                let mut def_cnt = 0usize;
                while let Some((peer, tid, ssn_opt)) = infra.ampdu_tx.pop_pending_bar_with_ssn() {
                    let is_sta_peer = infra.sta.has_target_ap && infra.sta.target_ap.bssid == peer;
                    let sleeping = !is_sta_peer && infra.ap.is_ap_client_sleeping(&peer);
                    let has_queued = qio.has_queued_tx_for_ra(&peer)
                        || (ssn_opt.is_none() && infra.ampdu_tx.queued_count(&peer, tid) > 0);
                    if sleeping || has_queued {
                        if def_cnt < deferred.len() {
                            deferred[def_cnt] = (peer, tid, ssn_opt);
                            def_cnt += 1;
                        }
                    } else {
                        let ta = if is_sta_peer {
                            infra.sta.cfg.own_mac
                        } else {
                            infra.ap.cfg.own_mac
                        };
                        let _ = ampdu::send_compressed_bar_at(
                            &infra.ba,
                            peer,
                            ta,
                            tid,
                            ssn_opt,
                            &mut qio,
                        );
                    }
                }
                for &(peer, tid, ssn_opt) in deferred.iter().take(def_cnt) {
                    if let Some(ssn) = ssn_opt {
                        infra.ampdu_tx.record_pending_bar_at(peer, tid, ssn);
                    } else {
                        infra.ampdu_tx.record_pending_bar(peer, tid);
                    }
                }
            }

            let mut out_cnt = 0usize;
            let mut expired = [(ZERO_MAC, 0u8); 8];
            let mut exp_cnt = 0usize;

            let scratch = &mut infra.ba_scratch;
            infra.ba.ampdu_tick(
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
                    if let ampdu::AmpduTickEvent::RxSessionExpired { peer_mac, tid } = ev {
                        if exp_cnt < expired.len() {
                            expired[exp_cnt] = (peer_mac, tid);
                            exp_cnt += 1;
                        }
                    }
                },
            );

            for idx in 0..out_cnt {
                let mlen = infra.ba_scratch.mpdus[idx].1 as usize;
                if mlen > 1 {
                    let hdr_byte = infra.ba_scratch.mpdus[idx].0[0];
                    let tag = hdr_byte >> 4;
                    let st_crypto = match hdr_byte & 0x03 {
                        1 => RxCryptoStatus::HwOk,
                        2 => RxCryptoStatus::HwKeyMiss,
                        _ => RxCryptoStatus::None,
                    };
                    if tag == 1 {
                        infra.sta.deliver_data_mpdu(
                            &infra.ba_scratch.mpdus[idx].0[1..mlen],
                            st_crypto,
                            now_us,
                            &mut qio,
                            &mut infra.rates,
                            &mut infra.ba,
                            &mut infra.ampdu_tx,
                        );
                    } else if tag == 2 {
                        infra.ap.deliver_data_mpdu(
                            &infra.ba_scratch.mpdus[idx].0[1..mlen],
                            st_crypto,
                            now_us,
                            &mut qio,
                            &mut infra.rates,
                            &mut infra.ba,
                            &mut infra.ampdu_tx,
                        );
                    }
                }
            }
            for &(peer_mac, tid) in expired.iter().take(exp_cnt) {
                qio.hw_ba_rx_teardown(&peer_mac, tid);
            }

            if matches!(mode, OperatingMode::Sta | OperatingMode::ApSta) {
                infra.sta.tick(
                    now_us,
                    &mut qio,
                    &mut infra.rates,
                    &mut infra.ba,
                    &mut infra.ampdu_tx,
                );
            }
            if matches!(mode, OperatingMode::Ap | OperatingMode::ApSta) {
                infra.ap.tick(
                    now_us,
                    &mut qio,
                    &mut infra.rates,
                    &mut infra.ba,
                    &mut infra.ampdu_tx,
                );
            }
        }
        self.sync_ap_channel_to_sta();
        self.drain_tx_queues(now_us, io);
    }
}

fn rx_meta_from_hw(
    rx_ctrl: &sys::wifi_pkt_rx_ctrl_openmac_t,
    hw_crypto: RxCryptoStatus,
) -> RxFrameMeta {
    RxFrameMeta {
        rssi: rx_ctrl.rssi() as i8,
        rate: rx_ctrl.rate() as u8,
        mcs: rx_ctrl.mcs() as u8,
        sig_mode: rx_ctrl.sig_mode() as u8,
        cwb: rx_ctrl.cwb() != 0,
        sgi: rx_ctrl.sgi() != 0,
        channel: rx_ctrl.channel() as u8,
        secondary_channel: rx_ctrl.secondary_channel() as u8,
        filter_match: rx_ctrl.filter_match() as u8,
        timestamp_us: rx_ctrl.timestamp(),
        hw_crypto,
    }
}

fn write_u32_dec(buf: &mut [u8], pos: &mut usize, mut val: u32) {
    let mut tmp = [0u8; 10];
    let mut n = 0usize;
    if val == 0 {
        tmp[0] = b'0';
        n = 1;
    } else {
        while val > 0 && n < tmp.len() {
            tmp[n] = b'0' + (val % 10) as u8;
            val /= 10;
            n += 1;
        }
    }
    for i in (0..n).rev() {
        if *pos < buf.len() {
            buf[*pos] = tmp[i];
            *pos += 1;
        }
    }
}

fn write_str(buf: &mut [u8], pos: &mut usize, s: &str) {
    for &b in s.as_bytes() {
        if *pos < buf.len() {
            buf[*pos] = b;
            *pos += 1;
        }
    }
}

fn write_hex_u8(buf: &mut [u8], pos: &mut usize, val: u8) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    write_str(buf, pos, "0x");
    if *pos < buf.len() {
        buf[*pos] = HEX[(val >> 4) as usize];
        *pos += 1;
    }
    if *pos < buf.len() {
        buf[*pos] = HEX[(val & 0x0F) as usize];
        *pos += 1;
    }
}

#[inline(never)]
fn log_bad_rx_state(count: u32, rx_state: u8, sig_len: usize, fc0: u8, fc1: u8) {
    let mut line = [0u8; 128];
    let mut p = 0usize;
    write_str(&mut line, &mut p, "rx_drop #");
    write_u32_dec(&mut line, &mut p, count);
    write_str(&mut line, &mut p, " rx_state=");
    write_hex_u8(&mut line, &mut p, rx_state);
    write_str(&mut line, &mut p, " sig_len=");
    write_u32_dec(&mut line, &mut p, sig_len as u32);
    write_str(&mut line, &mut p, " fc=");
    write_hex_u8(&mut line, &mut p, fc0);
    write_str(&mut line, &mut p, ",");
    write_hex_u8(&mut line, &mut p, fc1);
    if let Ok(msg) = core::str::from_utf8(&line[..p]) {
        ffi::log_msg(2, "rust_mac", msg);
    }
}

/// TX outcome telemetry accumulated across all modes for the stats lines:
/// total hardware retries, frames that needed at least one retry, and
/// completions that never got an ACK.
static TX_RETRY_TOTAL: AtomicU32 = AtomicU32::new(0);
static TX_RETRY_FRAMES: AtomicU32 = AtomicU32::new(0);
static TX_ACK_FAIL: AtomicU32 = AtomicU32::new(0);

/// Appends full TX-pipeline telemetry (target builds only): hardware
/// arm-to-complete latency, slot pressure, software CCMP encrypt cost and
/// TX retry/ack-fail counts. Used to localise the single-MPDU throughput
/// ceiling (host builds emit nothing).
#[cfg(any(target_arch = "xtensa", target_os = "none"))]
unsafe fn write_tx_telemetry(line: &mut [u8; 512], p: &mut usize) {
    extern "C" {
        fn openmac_hw_tx_stats(
            complete_count: *mut u32,
            lat_sum_us: *mut u32,
            lat_max_us: *mut u32,
            slots_full: *mut u32,
            submit_fail: *mut u32,
        );
        fn openmac_crypto_stats(
            enc_n: *mut u32,
            enc_sum_us: *mut u32,
            dec_n: *mut u32,
            dec_sum_us: *mut u32,
        );
    }
    let mut n = 0u32;
    let mut sum = 0u32;
    let mut mx = 0u32;
    let mut sf = 0u32;
    let mut fail = 0u32;
    openmac_hw_tx_stats(&mut n, &mut sum, &mut mx, &mut sf, &mut fail);
    // Field budget: the log layer truncates around 256 bytes, so the STA
    // line keeps only the load-bearing telemetry (slot pressure, completion
    // latency, encrypt cost, retry/ack-fail).
    let _ = (mx, fail);
    write_str(line, p, " slotsfull=");
    write_u32_dec(line, p, sf);
    if n > 0 {
        write_str(line, p, " cmpl_avg=");
        write_u32_dec(line, p, sum / n);
    }
    let mut en = 0u32;
    let mut esum = 0u32;
    let mut dn = 0u32;
    let mut dsum = 0u32;
    openmac_crypto_stats(&mut en, &mut esum, &mut dn, &mut dsum);
    if en > 0 {
        write_str(line, p, " enc_avg=");
        write_u32_dec(line, p, esum / en);
    }
    write_str(line, p, " retry=");
    write_u32_dec(line, p, TX_RETRY_TOTAL.load(Ordering::Relaxed));
    write_str(line, p, " retryf=");
    write_u32_dec(line, p, TX_RETRY_FRAMES.load(Ordering::Relaxed));
    write_str(line, p, " ackfail=");
    write_u32_dec(line, p, TX_ACK_FAIL.load(Ordering::Relaxed));
}

/// Telemetry for the dedicated Mesh+AP third stats line: completion
/// latency, slot pressure, crypto cost and TX retry/ack-fail counts.
#[cfg(any(target_arch = "xtensa", target_os = "none"))]
unsafe fn write_tx_telemetry_ap3(line: &mut [u8; 512], p: &mut usize) {
    extern "C" {
        fn openmac_hw_tx_stats(
            complete_count: *mut u32,
            lat_sum_us: *mut u32,
            lat_max_us: *mut u32,
            slots_full: *mut u32,
            submit_fail: *mut u32,
        );
        fn openmac_crypto_stats(
            enc_n: *mut u32,
            enc_sum_us: *mut u32,
            dec_n: *mut u32,
            dec_sum_us: *mut u32,
        );
    }
    let mut n = 0u32;
    let mut sum = 0u32;
    let mut mx = 0u32;
    let mut sf = 0u32;
    let mut fail = 0u32;
    openmac_hw_tx_stats(&mut n, &mut sum, &mut mx, &mut sf, &mut fail);
    if n > 0 {
        write_str(line, p, " cmpl_avg=");
        write_u32_dec(line, p, sum / n);
        write_str(line, p, " cmpl_max=");
        write_u32_dec(line, p, mx);
    }
    write_str(line, p, " slotsfull=");
    write_u32_dec(line, p, sf);
    write_str(line, p, " subfail=");
    write_u32_dec(line, p, fail);
    let mut en = 0u32;
    let mut esum = 0u32;
    let mut dn = 0u32;
    let mut dsum = 0u32;
    openmac_crypto_stats(&mut en, &mut esum, &mut dn, &mut dsum);
    if en > 0 {
        write_str(line, p, " enc_avg=");
        write_u32_dec(line, p, esum / en);
    }
    if dn > 0 {
        write_str(line, p, " dec_avg=");
        write_u32_dec(line, p, dsum / dn);
    }
    write_str(line, p, " retry=");
    write_u32_dec(line, p, TX_RETRY_TOTAL.load(Ordering::Relaxed));
    write_str(line, p, " ackfail=");
    write_u32_dec(line, p, TX_ACK_FAIL.load(Ordering::Relaxed));
}

#[cfg(not(any(target_arch = "xtensa", target_os = "none")))]
unsafe fn write_tx_telemetry(_line: &mut [u8; 512], _p: &mut usize) {}

#[cfg(not(any(target_arch = "xtensa", target_os = "none")))]
unsafe fn write_tx_telemetry_ap3(_line: &mut [u8; 512], _p: &mut usize) {}

#[inline(never)]
fn log_periodic_stats<IO: MacBackendIo>(rt: &MacRuntime<IO>) {
    let mut line = [0u8; 512];
    let mut p = 0usize;
    match rt.cfg.mode {
        OperatingMode::Mesh => {
            if let Some(mesh) = rt.mesh() {
                let st = mesh.stats();
                write_str(&mut line, &mut p, "mode=mesh peers=");
                write_u32_dec(&mut line, &mut p, st.estab_peers as u32);
                write_str(&mut line, &mut p, " ch=");
                write_u32_dec(&mut line, &mut p, st.channel as u32);
                write_str(&mut line, &mut p, " tx=");
                write_u32_dec(&mut line, &mut p, st.fwd.tx_unicast + st.fwd.tx_multicast);
                write_str(&mut line, &mut p, " rx=");
                write_u32_dec(&mut line, &mut p, st.fwd.rx_delivered);
                write_str(&mut line, &mut p, " dec_err=");
                write_u32_dec(&mut line, &mut p, st.fwd.rx_decrypt_errors);
                write_str(&mut line, &mut p, " nopeer=");
                write_u32_dec(&mut line, &mut p, st.fwd.tx_dropped_no_peer);
                write_str(&mut line, &mut p, " qpend=");
                write_u32_dec(&mut line, &mut p, st.fwd.tx_queued);
                write_str(&mut line, &mut p, " ba_rx=");
                write_u32_dec(&mut line, &mut p, st.ba_rx_reordered);
                write_str(&mut line, &mut p, " addba_tx=");
                write_u32_dec(&mut line, &mut p, st.addba_tx);
                write_str(&mut line, &mut p, " addba_rx=");
                write_u32_dec(&mut line, &mut p, st.addba_rx);
                let mut n = 0usize;
                while let Some((mac, rd, rssi, fails)) = mesh.rates.active_peer_info(n) {
                    write_str(&mut line, &mut p, " | peer=");
                    write_hex_u8(&mut line, &mut p, mac[4]);
                    write_hex_u8(&mut line, &mut p, mac[5]);
                    write_str(&mut line, &mut p, " rate=");
                    write_hex_u8(&mut line, &mut p, rd.phy_rate as u8);
                    write_str(&mut line, &mut p, " ht40=");
                    write_u32_dec(&mut line, &mut p, rd.ht40 as u32);
                    write_str(&mut line, &mut p, " rssi=-");
                    write_u32_dec(&mut line, &mut p, (rssi as i32).unsigned_abs());
                    write_str(&mut line, &mut p, " fail=");
                    write_u32_dec(&mut line, &mut p, fails as u32);
                    n += 1;
                    if n >= 3 {
                        break;
                    }
                }
            }
        }
        OperatingMode::MeshAp => {
            if let Some(ma) = rt.mesh_ap() {
                let st = ma.mesh.stats();
                write_str(&mut line, &mut p, "mode=mesh+ap peers=");
                write_u32_dec(&mut line, &mut p, st.estab_peers as u32);
                write_str(&mut line, &mut p, " ap_stas=");
                write_u32_dec(&mut line, &mut p, ma.ap.authorized_count() as u32);
                write_str(&mut line, &mut p, " ch=");
                write_u32_dec(&mut line, &mut p, st.channel as u32);
                write_str(&mut line, &mut p, " ap2m=");
                write_u32_dec(&mut line, &mut p, ma.bridge_ap_to_mesh);
                write_str(&mut line, &mut p, " m2ap=");
                write_u32_dec(&mut line, &mut p, ma.bridge_mesh_to_ap);
                write_str(&mut line, &mut p, " tx=");
                write_u32_dec(&mut line, &mut p, st.fwd.tx_unicast + st.fwd.tx_multicast);
                write_str(&mut line, &mut p, " rx=");
                write_u32_dec(&mut line, &mut p, st.fwd.rx_delivered);
                write_str(&mut line, &mut p, " m_dec_err=");
                write_u32_dec(&mut line, &mut p, st.fwd.rx_decrypt_errors);
                write_str(&mut line, &mut p, " nopeer=");
                write_u32_dec(&mut line, &mut p, st.fwd.tx_dropped_no_peer);
                write_str(&mut line, &mut p, " qpend=");
                write_u32_dec(&mut line, &mut p, st.fwd.tx_queued);
                write_str(&mut line, &mut p, " ap_dec_err=");
                write_u32_dec(&mut line, &mut p, ma.ap.stats.rx_decrypt_errors);
                // The log layer truncates around 256 bytes, so emit the AP RX
                // breakdown and TX/rate fields as a second stats line.
                if let Ok(msg) = core::str::from_utf8(&line[..p]) {
                    ffi::log_msg(3, "rust_mac", msg);
                }
                p = 0;
                write_str(&mut line, &mut p, "mode=mesh+ap2 rxdata=");
                write_u32_dec(&mut line, &mut p, ma.ap.stats.rx_mpdu_seen);
                write_str(&mut line, &mut p, " dec_mic=");
                write_u32_dec(&mut line, &mut p, ma.ap.stats.dec_err_mic);
                write_str(&mut line, &mut p, " dec_nokey=");
                write_u32_dec(&mut line, &mut p, ma.ap.stats.dec_err_nokey);
                write_str(&mut line, &mut p, " dec_replay=");
                write_u32_dec(&mut line, &mut p, ma.ap.stats.dec_err_replay);
                write_str(&mut line, &mut p, " dec_hw=");
                write_u32_dec(&mut line, &mut p, ma.ap.stats.dec_err_hw_mic);
                write_str(&mut line, &mut p, " dec_unauth=");
                write_u32_dec(&mut line, &mut p, ma.ap.stats.dec_err_unauth);
                write_str(&mut line, &mut p, " dec_short=");
                write_u32_dec(&mut line, &mut p, ma.ap.stats.dec_err_short);
                write_str(&mut line, &mut p, " addba_tx=");
                write_u32_dec(&mut line, &mut p, ma.ap.stats.addba_tx);
                write_str(&mut line, &mut p, " m_addba_tx=");
                write_u32_dec(&mut line, &mut p, st.addba_tx);
                write_str(&mut line, &mut p, " addba_rx=");
                write_u32_dec(&mut line, &mut p, ma.ap.stats.addba_rx);
                write_str(&mut line, &mut p, " ba_hwfail=");
                write_u32_dec(&mut line, &mut p, ma.ap.stats.ba_hw_setup_fail);
                write_str(&mut line, &mut p, " m_tx_fail=");
                write_u32_dec(&mut line, &mut p, ma.mesh_tx_fail);
                write_str(&mut line, &mut p, " ap_tx_fail=");
                write_u32_dec(&mut line, &mut p, ma.ap_tx_fail);
                if let Some((_, rd, _, _)) = ma.mesh.rates.active_peer_info(0) {
                    write_str(&mut line, &mut p, " m_rate=");
                    write_hex_u8(&mut line, &mut p, rd.phy_rate as u8);
                }
                if let Some((_, rd, _, _)) = ma.ap_rates.active_peer_info(0) {
                    write_str(&mut line, &mut p, " ap_rate=");
                    write_hex_u8(&mut line, &mut p, rd.phy_rate as u8);
                }
                let drops = ma.cap_dropped();
                if drops > 0 {
                    write_str(&mut line, &mut p, " cap_drop=");
                    write_u32_dec(&mut line, &mut p, drops);
                }
                let txq_drops = rt.tx_sw_q_mesh.dropped().saturating_add(rt.tx_sw_q_ap.dropped());
                if txq_drops > 0 {
                    write_str(&mut line, &mut p, " txq_drop=");
                    write_u32_dec(&mut line, &mut p, txq_drops);
                }
                // The ap2 line is already long; log it first, then emit the
                // telemetry on a dedicated third line so neither truncates.
                if let Ok(msg) = core::str::from_utf8(&line[..p]) {
                    ffi::log_msg(3, "rust_mac", msg);
                }
                p = 0;
                write_str(&mut line, &mut p, "mode=mesh+ap3 ");
                unsafe { write_tx_telemetry_ap3(&mut line, &mut p) };
            }
        }
        OperatingMode::Sta => {
            if let Some(sta) = rt.sta() {
                write_str(&mut line, &mut p, "mode=sta state=");
                write_u32_dec(&mut line, &mut p, sta.state as u32);
                write_str(&mut line, &mut p, " ch=");
                write_u32_dec(&mut line, &mut p, sta.active_channel as u32);
                write_str(&mut line, &mut p, " tx=");
                write_u32_dec(&mut line, &mut p, sta.stats.tx_data);
                write_str(&mut line, &mut p, " rx=");
                write_u32_dec(&mut line, &mut p, sta.stats.rx_data);
                write_str(&mut line, &mut p, " dec_err=");
                write_u32_dec(&mut line, &mut p, sta.stats.rx_decrypt_errors);
                write_str(&mut line, &mut p, " ba_rx=");
                write_u32_dec(&mut line, &mut p, sta.stats.ba_rx_reordered);
                write_str(&mut line, &mut p, " addba_tx=");
                write_u32_dec(&mut line, &mut p, sta.stats.addba_tx);
                write_str(&mut line, &mut p, " addba_rx=");
                write_u32_dec(&mut line, &mut p, sta.stats.addba_rx);
                if let Some(infra) = rt.infra() {
                    if let Some((_, rd, rssi, _)) = infra.rates.active_peer_info(0) {
                        write_str(&mut line, &mut p, " rate=");
                        write_hex_u8(&mut line, &mut p, rd.phy_rate as u8);
                        write_str(&mut line, &mut p, " rssi=-");
                        write_u32_dec(&mut line, &mut p, (rssi as i32).unsigned_abs());
                    }
                }
                unsafe { write_tx_telemetry(&mut line, &mut p) };
            }
        }
        OperatingMode::Ap => {
            if let Some(ap) = rt.ap() {
                write_str(&mut line, &mut p, "mode=ap stas=");
                write_u32_dec(&mut line, &mut p, ap.authorized_count() as u32);
                write_str(&mut line, &mut p, " ch=");
                write_u32_dec(&mut line, &mut p, ap.cfg.channel as u32);
                write_str(&mut line, &mut p, " tx=");
                write_u32_dec(&mut line, &mut p, ap.stats.tx_data);
                write_str(&mut line, &mut p, " rx=");
                write_u32_dec(&mut line, &mut p, ap.stats.rx_data);
                write_str(&mut line, &mut p, " dec_err=");
                write_u32_dec(&mut line, &mut p, ap.stats.rx_decrypt_errors);
                write_str(&mut line, &mut p, " ba_rx=");
                write_u32_dec(&mut line, &mut p, ap.stats.ba_rx_reordered);
                write_str(&mut line, &mut p, " addba_tx=");
                write_u32_dec(&mut line, &mut p, ap.stats.addba_tx);
                write_str(&mut line, &mut p, " addba_rx=");
                write_u32_dec(&mut line, &mut p, ap.stats.addba_rx);
            }
        }
        OperatingMode::ApSta => {
            if let (Some(sta), Some(ap)) = (rt.sta(), rt.ap()) {
                write_str(&mut line, &mut p, "mode=apsta sta_st=");
                write_u32_dec(&mut line, &mut p, sta.state as u32);
                write_str(&mut line, &mut p, " ap_stas=");
                write_u32_dec(&mut line, &mut p, ap.authorized_count() as u32);
                write_str(&mut line, &mut p, " ch=");
                write_u32_dec(&mut line, &mut p, sta.active_channel as u32);
                write_str(&mut line, &mut p, " dec_err=");
                write_u32_dec(
                    &mut line,
                    &mut p,
                    sta.stats.rx_decrypt_errors + ap.stats.rx_decrypt_errors,
                );
                write_str(&mut line, &mut p, " ba_rx=");
                write_u32_dec(
                    &mut line,
                    &mut p,
                    sta.stats.ba_rx_reordered + ap.stats.ba_rx_reordered,
                );
                write_str(&mut line, &mut p, " addba_tx=");
                write_u32_dec(&mut line, &mut p, sta.stats.addba_tx + ap.stats.addba_tx);
                write_str(&mut line, &mut p, " addba_rx=");
                write_u32_dec(&mut line, &mut p, sta.stats.addba_rx + ap.stats.addba_rx);
            }
        }
    }
    if let Ok(msg) = core::str::from_utf8(&line[..p]) {
        ffi::log_msg(3, "rust_mac", msg);
    }
}

#[inline(never)]
fn init_runtime_from_c(rt: &mut MacRuntime<HardwareBackendIo>, io: &mut HardwareBackendIo) -> i64 {
    let mut raw_cfg = unsafe { core::mem::zeroed::<ffi::sys::rs_openmac_cfg_t>() };
    unsafe { ffi::sys::rs_get_runtime_cfg(&mut raw_cfg) };
    let initial_cfg = OpenMacConfig::from(&raw_cfg);
    let now_us = io.now_us();
    rt.init(initial_cfg, now_us, io);
    if matches!(rt.cfg.mode, OperatingMode::Mesh | OperatingMode::MeshAp) || rt.cfg.sta_auto_connect {
        rt.start(now_us, io);
    }
    publish_snapshot(rt);
    now_us
}

#[inline(never)]
fn poll_commands_from_c(rt: &mut MacRuntime<HardwareBackendIo>, io: &mut HardwareBackendIo) -> bool {
    let mut raw_cmd = unsafe { core::mem::zeroed::<ffi::sys::rs_mac_cmd_t>() };
    let mut raw_cfg = unsafe { core::mem::zeroed::<ffi::sys::rs_openmac_cfg_t>() };
    let mut handled = false;
    while unsafe { ffi::sys::rs_poll_mac_command(&mut raw_cmd) } {
        handled = true;
        let cmd = MacCommand::from(&raw_cmd);
        let now_us = io.now_us();
        let reloaded = if cmd.kind == MacCommandKind::UpdateCfg {
            unsafe { ffi::sys::rs_get_runtime_cfg(&mut raw_cfg) };
            Some(OpenMacConfig::from(&raw_cfg))
        } else {
            None
        };
        rt.handle_command(&cmd, reloaded.as_ref(), now_us, io);
    }
    handled
}

/// Top-level Rust 802.11 MAC event loop task invoked by `c_mac_task()`.
#[no_mangle]
pub extern "C" fn rust_mac_task() {
    use core::ffi::c_void;
    use ffi::sys::{rs_event_type_t, rs_get_next_mac_event_raw, rs_request_tx_pwctrl_background};

    const RX_STAGE_BUF_LEN: usize = 3964;

    #[cfg(all(
        openmac_target_esp32s3,
        any(target_arch = "xtensa", target_os = "none")
    ))]
    #[repr(C)]
    struct MacTaskArena {
        rt: MacRuntime<HardwareBackendIo>,
        rx_stage: [u8; RX_STAGE_BUF_LEN],
    }

    #[cfg(not(all(
        openmac_target_esp32s3,
        any(target_arch = "xtensa", target_os = "none")
    )))]
    static mut STATIC_RX_STAGE: [u8; RX_STAGE_BUF_LEN] = [0u8; RX_STAGE_BUF_LEN];

    ffi::log_msg(3, "rust_mac", "Rust 802.11 MAC task started");

    let mut io = HardwareBackendIo;
    #[cfg(not(all(
        openmac_target_esp32s3,
        any(target_arch = "xtensa", target_os = "none")
    )))]
    let (rt_ptr, rx_stage_ptr) = {
        // Zero-initialise static `.dram0.bss` runtime directly in place (zero stack temporary).
        let p = core::ptr::addr_of_mut!(STATIC_MAC_RUNTIME) as *mut MacRuntime<HardwareBackendIo>;
        let s = core::ptr::addr_of_mut!(STATIC_RX_STAGE);
        unsafe {
            core::ptr::write_bytes(p, 0, 1);
            core::ptr::write_bytes(s, 0, 1);
        }
        (p, s)
    };
    #[cfg(all(
        openmac_target_esp32s3,
        any(target_arch = "xtensa", target_os = "none")
    ))]
    let (rt_ptr, rx_stage_ptr) = unsafe {
        const MALLOC_CAP_SPIRAM: u32 = 1 << 10;
        let sz = core::mem::size_of::<MacTaskArena>();
        let mut p = openmac_idf_sys::raw::heap_caps_calloc(
            1,
            sz,
            MALLOC_CAP_SPIRAM | openmac_idf_sys::raw::MALLOC_CAP_8BIT,
        ) as *mut MacTaskArena;
        if p.is_null() {
            p = openmac_idf_sys::raw::heap_caps_calloc(
                1,
                sz,
                openmac_idf_sys::raw::MALLOC_CAP_INTERNAL | openmac_idf_sys::raw::MALLOC_CAP_8BIT,
            ) as *mut MacTaskArena;
            ffi::log_msg(3, "rust_mac", "MacRuntime allocated in internal DRAM");
        } else {
            ffi::log_msg(3, "rust_mac", "MacRuntime allocated in PSRAM");
        }
        assert!(!p.is_null(), "rust_mac: failed to allocate MacRuntime");
        (core::ptr::addr_of_mut!((*p).rt), core::ptr::addr_of_mut!((*p).rx_stage))
    };
    let rt = unsafe { &mut *rt_ptr };
    let rx_stage = unsafe { &mut *rx_stage_ptr };
    let mut now_us = init_runtime_from_c(rt, &mut io);

    let mut last_pwctrl_us = now_us;
    let mut last_stats_us = now_us;
    let mut last_snap_us = now_us;
    let mut last_yield_us = now_us;
    let mut consecutive_events: u32 = 0;
    let mut rx_err_count: u32 = 0;

    #[inline(always)]
    unsafe fn dispatch_raw_mac_event(
        rt: &mut MacRuntime<HardwareBackendIo>,
        rx_stage: &mut [u8; RX_STAGE_BUF_LEN],
        io: &mut HardwareBackendIo,
        event_type: ffi::sys::rs_event_type_t,
        ptr: *mut core::ffi::c_void,
        len: usize,
        now_us: i64,
        rx_err_count: &mut u32,
    ) {
        use ffi::sys::{
            dma_list_item, rs_dma_get_hw_crypto_status, rs_event_type_t, rs_recycle_dma_item,
            rs_recycle_mac_tx_data, rs_recycle_tx_status, rs_tx_status_t,
        };
        match event_type {
            rs_event_type_t::EVENT_TYPE_PHY_RX_DATA if !ptr.is_null() => {
                let item = ptr as *mut dma_list_item;
                let pkt = (*item).packet;
                let mut staged: Option<(usize, RxFrameMeta, RxCryptoStatus)> = None;
                if !pkt.is_null() {
                    let rx_ctrl = &(*pkt).rx_ctrl;
                    let sig_len = rx_ctrl.sig_len() as usize;
                    let rx_state = rx_ctrl.rx_state() as u8;
                    let rx_state_ok = rx_state == 0
                        || rx_state == 0x40
                        || rx_state == 0x44
                        || rx_state == 0x05
                        || rx_state == 0x10;
                    // Accept up to full IEEE 802.11n 3839-byte A-MSDUs (`sig_len <= 3964`,
                    // matching ESP32-S3 `RX_BUFFER_SIZE = 3968`; `hardware.rs` already
                    // enforces `sig_len <= RX_BUFFER_SIZE` per target before queueing).
                    if rx_state_ok && sig_len >= 20 && sig_len <= 3964 {
                        let frame_len = sig_len - 4;
                        let hw_st = RxCryptoStatus::from(rs_dma_get_hw_crypto_status(item));
                        let meta = rx_meta_from_hw(rx_ctrl, hw_st);
                        core::ptr::copy_nonoverlapping(
                            (*pkt).payload.as_ptr(),
                            rx_stage.as_mut_ptr(),
                            frame_len,
                        );
                        staged = Some((frame_len, meta, hw_st));
                    } else if !rx_state_ok {
                        *rx_err_count = rx_err_count.wrapping_add(1);
                        if *rx_err_count <= 10 || (*rx_err_count % 500) == 0 {
                            let (fc0, fc1) = if sig_len >= 2 {
                                let pl = (*pkt).payload.as_ptr();
                                (*pl, *pl.add(1))
                            } else {
                                (0, 0)
                            };
                            log_bad_rx_state(*rx_err_count, rx_state, sig_len, fc0, fc1);
                        }
                    }
                }
                // Recycle the internal-SRAM RX DMA descriptor immediately BEFORE running
                // dual-CCMP decryption/encryption, L2 bridging, and TX submission so WDEV
                // never exhausts `RX_CHAIN_BEGIN` or suppresses SIFS Auto-ACKs on bursts.
                rs_recycle_dma_item(item);
                if let Some((frame_len, meta, hw_st)) = staged {
                    rt.on_rx_frame(&rx_stage[..frame_len], &meta, hw_st, now_us, io);
                }
            }
            rs_event_type_t::EVENT_TYPE_MAC_TX_DATA_FRAME if !ptr.is_null() => {
                if len >= 15 {
                    let raw = core::slice::from_raw_parts(ptr as *const u8, len);
                    let iface = match raw[0] {
                        0 => sys::rs_mac_interface_type_t::STA_1_MAC_INTERFACE_TYPE,
                        1 => sys::rs_mac_interface_type_t::STA_2_MAC_INTERFACE_TYPE,
                        2 => sys::rs_mac_interface_type_t::AP_1_MAC_INTERFACE_TYPE,
                        3 => sys::rs_mac_interface_type_t::AP_2_MAC_INTERFACE_TYPE,
                        _ => sys::rs_mac_interface_type_t::MESH_1_MAC_INTERFACE_TYPE,
                    };
                    let _ = rt.on_tx_netif(iface, &raw[1..], now_us, io);
                }
                rs_recycle_mac_tx_data(ptr as *mut u8);
            }
            rs_event_type_t::EVENT_TYPE_PHY_TX_STATUS if !ptr.is_null() => {
                let status_ptr = ptr as *mut rs_tx_status_t;
                let outcome = TxOutcome::from(&*status_ptr);
                rt.on_tx_status(&outcome, now_us, io);
                rs_recycle_tx_status(status_ptr);
            }
            _ => {}
        }
    }

    loop {
        let had_cmd = poll_commands_from_c(rt, &mut io);

        let mut event_type = rs_event_type_t::EVENT_TYPE_MAC_FREE_RX_DATA;
        let mut ptr: *mut c_void = core::ptr::null_mut();
        let mut len: usize = 0;

        let wait_ms: u32 = if rt.tx_pending() { 1 } else { 20 };
        if unsafe { rs_get_next_mac_event_raw(wait_ms, &mut event_type, &mut ptr, &mut len) } {
            consecutive_events = consecutive_events.saturating_add(1);
            now_us = io.now_us();
            unsafe {
                dispatch_raw_mac_event(
                    rt,
                    rx_stage,
                    &mut io,
                    event_type,
                    ptr,
                    len,
                    now_us,
                    &mut rx_err_count,
                );
                // Batch-drain up to 15 additional ready events non-blockingly (up to 16
                // events per `rt.tick()`) so 2-subframe A-MSDU unpacks and TX status
                // completions drain smoothly in one batch while amortising PSRAM overhead.
                for _ in 0..15 {
                    if !rs_get_next_mac_event_raw(0, &mut event_type, &mut ptr, &mut len) {
                        break;
                    }
                    consecutive_events = consecutive_events.saturating_add(1);
                    now_us = io.now_us();
                    dispatch_raw_mac_event(
                        rt,
                        rx_stage,
                        &mut io,
                        event_type,
                        ptr,
                        len,
                        now_us,
                        &mut rx_err_count,
                    );
                }
            }
        } else {
            now_us = io.now_us();
            consecutive_events = 0;
            last_yield_us = now_us;
        }

        rt.tick(now_us, &mut io);

        // When no further events are queued, flush lone A-MPDU subframes now rather than
        // waiting up to the 20 ms idle poll interval (RTT +20 ms, ~0.4 Mbps TCP). Under
        // load the queue is non-empty, so aggregation still batches up to 8 subframes.
        if rt.tx_pending() && unsafe { ffi::sys::rs_mac_event_queue_depth() } == 0 {
            rt.flush_tx_aggregation(&mut io);
        }

        if now_us.saturating_sub(last_pwctrl_us) >= PWCTRL_INTERVAL_US {
            last_pwctrl_us = now_us;
            unsafe { rs_request_tx_pwctrl_background() };
        }
        if now_us.saturating_sub(last_stats_us) >= STATS_LOG_INTERVAL_US {
            last_stats_us = now_us;
            log_periodic_stats(rt);
        }

        if had_cmd
            || consecutive_events == 0
            || now_us.saturating_sub(last_snap_us) >= 20_000
        {
            last_snap_us = now_us;
            publish_snapshot(rt);
        }

        // Prevent `rs_wifi` (priority 22, Core 0) from starving `IDLE0` and triggering
        // `task_wdt` when `rust_mac_event_queue` stays continuously non-empty under
        // UDP/TCP saturation.
        if (consecutive_events >= 32 && now_us.saturating_sub(last_yield_us) >= 100_000)
            || consecutive_events >= 512
        {
            ffi::task_yield_or_delay(1);
            consecutive_events = 0;
            now_us = io.now_us();
            last_yield_us = now_us;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::ffi::{ct_eq, sys, zeroize_bytes};
    use super::*;
    use crate::crypto::{ccmp_encrypt_frame, Key16};
    use crate::frame::ccmp_parse_hdr;
    use crate::rate::PHY_RATE_MCS0_LGI;
    use crate::types::{AuthMode, KeyCipher, TxFrameRequest};

    #[derive(Clone)]
    #[allow(dead_code)]
    struct SimTx {
        payload: std::vec::Vec<u8>,
        rate: u32,
        flags: u8,
        crypto_key_slot: u8,
    }

    struct SimIo {
        sta_mac: MacAddr,
        ap_mac: MacAddr,
        mesh_mac: MacAddr,
        tx_queue: std::vec::Vec<SimTx>,
        rx_eth: std::vec::Vec<(sys::rs_mac_interface_type_t, std::vec::Vec<u8>)>,
        hw_keys: [Option<(MacAddr, [u8; 16])>; 16],
        mode: OperatingMode,
        channel: u8,
        bw: ChannelBandwidth,
        seed: u64,
    }

    impl SimIo {
        fn new(sta_mac: MacAddr, ap_mac: MacAddr, seed: u64) -> Self {
            Self {
                sta_mac,
                ap_mac,
                mesh_mac: sta_mac,
                tx_queue: std::vec::Vec::new(),
                rx_eth: std::vec::Vec::new(),
                hw_keys: [None; 16],
                mode: OperatingMode::Mesh,
                channel: 1,
                bw: ChannelBandwidth::Bw20,
                seed,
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
            self.tx_queue.push(SimTx {
                payload: req.payload.to_vec(),
                rate: req.rate,
                flags: req.flags,
                crypto_key_slot: req.crypto_key_slot,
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
            for req in requests {
                self.tx_queue.push(SimTx {
                    payload: req.payload.to_vec(),
                    rate,
                    flags,
                    crypto_key_slot,
                });
            }
            Ok(())
        }
        fn rx_to_netif(&mut self, iface: sys::rs_mac_interface_type_t, eth: &[u8]) -> Result<(), ()> {
            self.rx_eth.push((iface, eth.to_vec()));
            Ok(())
        }
        fn mark_iface_up(&mut self, _: sys::rs_mac_interface_type_t) {}
        fn mark_iface_down(&mut self, _: sys::rs_mac_interface_type_t) {}
        fn change_channel_ex(&mut self, ch: u8, bw: ChannelBandwidth) {
            self.channel = ch;
            self.bw = bw;
        }
        fn set_operating_mode(&mut self, m: OperatingMode) {
            self.mode = m;
        }
        fn filters_set_scanning(&mut self, _: u8, _: &MacAddr) {}
        fn filters_set_client(&mut self, _: u8, _: &MacAddr, _: &MacAddr) {}
        fn filters_set_ap(&mut self, _: u8, _: &MacAddr) {}
        fn filters_set_mesh(&mut self, _: u8, _: &MacAddr) {}
        fn hw_crypto_set_key(&mut self, slot: u8, mac: &MacAddr, _: KeyCipher, key: &[u8; 16], _: bool) -> bool {
            self.hw_keys[slot as usize] = Some((*mac, *key));
            true
        }
        fn hw_crypto_clear_key(&mut self, slot: u8) {
            self.hw_keys[slot as usize] = None;
        }
        fn hw_ba_rx_setup(&mut self, _: &MacAddr, _: u8, _: u16, _: u8) -> bool { true }
        fn hw_ba_rx_teardown(&mut self, _: &MacAddr, _: u8) {}
        fn get_iface_mac(&self, iface: sys::rs_mac_interface_type_t) -> MacAddr {
            match iface {
                sys::rs_mac_interface_type_t::AP_1_MAC_INTERFACE_TYPE
                | sys::rs_mac_interface_type_t::AP_2_MAC_INTERFACE_TYPE
                | sys::rs_mac_interface_type_t::STA_2_MAC_INTERFACE_TYPE => self.ap_mac,
                sys::rs_mac_interface_type_t::MESH_1_MAC_INTERFACE_TYPE => self.mesh_mac,
                sys::rs_mac_interface_type_t::STA_1_MAC_INTERFACE_TYPE => self.sta_mac,
            }
        }
        fn post_wifi_event(&mut self, _: i32, _: &[u8]) {}
        fn notify_coex_tbtt(&mut self) {}
        fn log(&self, _: u8, _: &str, _: &str) {}
    }

    fn rx_meta(ch: u8) -> RxFrameMeta {
        RxFrameMeta {
            rssi: -44,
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

    fn encode_tx(tx: &SimTx, io: &SimIo) -> (std::vec::Vec<u8>, RxCryptoStatus) {
        if (tx.flags & (sys::RS_TX_FLAG_HW_ENCRYPT as u8)) == 0 {
            return (tx.payload.clone(), RxCryptoStatus::None);
        }
        let (_, key) = io.hw_keys[tx.crypto_key_slot as usize].unwrap();
        let (_, hlen) = MacHeader::parse(&tx.payload).unwrap();
        let mut chdr = [0u8; 8];
        chdr.copy_from_slice(&tx.payload[hlen..hlen + 8]);
        let (pn, kid) = ccmp_parse_hdr(&chdr).unwrap();
        let plain = &tx.payload[hlen + 8..tx.payload.len() - 8];
        let mut enc = [0u8; 1700];
        let elen = ccmp_encrypt_frame(&Key16::new(key), pn, kid, &tx.payload[..hlen], plain, &mut enc).unwrap();
        (enc[..elen].to_vec(), RxCryptoStatus::HwKeyMiss)
    }

    #[test]
    fn rx_ctrl_abi_size_matches_esp32s3() {
        assert_eq!(core::mem::size_of::<sys::wifi_pkt_rx_ctrl_openmac_t>(), 48);
    }

    #[test]
    fn crypto_ffi_sha256_and_hmac_vectors() {
        let msg = b"abc";
        let addrs = [msg.as_ptr()];
        let lens = [msg.len()];
        let mut digest = [0u8; 32];
        let rc = unsafe { sys::rs_crypto_sha256_vec(1, addrs.as_ptr(), lens.as_ptr(), digest.as_mut_ptr()) };
        assert_eq!(rc, 0);
        assert_eq!(
            digest,
            [
                0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea,
                0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
                0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c,
                0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad,
            ]
        );

        let key = [0x0bu8; 20];
        let data = b"Hi There";
        let d_addrs = [data.as_ptr()];
        let d_lens = [data.len()];
        let mut mac = [0u8; 32];
        let rc = unsafe {
            sys::rs_crypto_hmac_sha256_vec(
                key.as_ptr(),
                key.len(),
                1,
                d_addrs.as_ptr(),
                d_lens.as_ptr(),
                mac.as_mut_ptr(),
            )
        };
        assert_eq!(rc, 0);
        assert_eq!(
            mac,
            [
                0xb0, 0x34, 0x4c, 0x61, 0xd8, 0xdb, 0x38, 0x53,
                0x5c, 0xa8, 0xaf, 0xce, 0xaf, 0x0b, 0xf1, 0x2b,
                0x88, 0x1d, 0xc2, 0x00, 0xc9, 0x83, 0x3d, 0xa7,
                0x26, 0xe9, 0x37, 0x6c, 0x2e, 0x32, 0xcf, 0xf7,
            ]
        );
    }

    #[test]
    fn crypto_ffi_pbkdf2_cmac_and_ccm() {
        let mut dk = [0u8; 20];
        let rc = unsafe {
            sys::rs_crypto_pbkdf2_hmac_sha1(
                b"password".as_ptr(),
                8,
                b"salt".as_ptr(),
                4,
                1,
                dk.as_mut_ptr(),
                dk.len(),
            )
        };
        assert_eq!(rc, 0);
        assert_eq!(
            dk,
            [
                0x0c, 0x60, 0xc8, 0x0f, 0x96, 0x1f, 0x0e, 0x71, 0xf3, 0xa9,
                0xb5, 0x24, 0xaf, 0x60, 0x12, 0x06, 0x2f, 0xe0, 0x37, 0xa6,
            ]
        );

        let cmac_key = [
            0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6,
            0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c,
        ];
        let mut cmac = [0u8; 16];
        let rc = unsafe {
            sys::rs_crypto_aes_cmac_128_vec(
                cmac_key.as_ptr(),
                0,
                core::ptr::null(),
                core::ptr::null(),
                cmac.as_mut_ptr(),
            )
        };
        assert_eq!(rc, 0);
        assert_eq!(
            cmac,
            [
                0xbb, 0x1d, 0x69, 0x29, 0xe9, 0x59, 0x37, 0x28,
                0x7f, 0xa3, 0x7d, 0x12, 0x9b, 0x75, 0x67, 0x46,
            ]
        );

        let nonce = [0x11u8; 13];
        let aad = b"ccmp-aad-header";
        let plain = b"hello openmac ccmp-128";
        let mut cipher = [0u8; 22];
        let mut tag = [0u8; 8];
        let mut dec = [0u8; 22];

        let rc = unsafe {
            sys::rs_crypto_aes_ccm_encrypt(
                cmac_key.as_ptr(),
                nonce.as_ptr(),
                nonce.len(),
                aad.as_ptr(),
                aad.len(),
                plain.as_ptr(),
                plain.len(),
                cipher.as_mut_ptr(),
                tag.as_mut_ptr(),
                tag.len(),
            )
        };
        assert_eq!(rc, 0);
        assert_ne!(&cipher[..], &plain[..]);

        let rc = unsafe {
            sys::rs_crypto_aes_ccm_decrypt(
                cmac_key.as_ptr(),
                nonce.as_ptr(),
                nonce.len(),
                aad.as_ptr(),
                aad.len(),
                cipher.as_ptr(),
                cipher.len(),
                tag.as_ptr(),
                tag.len(),
                dec.as_mut_ptr(),
            )
        };
        assert_eq!(rc, 0);
        assert!(ct_eq(&dec, plain));
    }

    #[test]
    fn crypto_ffi_p256_and_rng() {
        let mut rng_buf = [0u8; 32];
        assert_eq!(unsafe { sys::rs_crypto_fill_random(rng_buf.as_mut_ptr(), rng_buf.len()) }, 0);
        assert_ne!(rng_buf, [0u8; 32]);

        let mut scalar_two = [0u8; 32];
        scalar_two[31] = 2;
        let mut g2 = [0u8; 64];
        assert_eq!(
            unsafe { sys::rs_crypto_p256_scalar_mul(scalar_two.as_ptr(), core::ptr::null(), g2.as_mut_ptr()) },
            0
        );
        assert!(unsafe { sys::rs_crypto_p256_point_is_on_curve(g2.as_ptr()) });
        zeroize_bytes(&mut rng_buf);
        assert_eq!(rng_buf, [0u8; 32]);
    }

    #[test]
    fn mac_runtime_apsta_concurrency_and_snapshot_queries() {
        let uplink_ap_mac = [0x02, 0xAA, 0x00, 0x00, 0x00, 0x01];
        let dut_sta_mac = [0x02, 0xBB, 0x00, 0x00, 0x00, 0x01];
        let dut_ap_mac = [0x02, 0xBB, 0x00, 0x00, 0x00, 0x02];
        let client_sta_mac = [0x02, 0xCC, 0x00, 0x00, 0x00, 0x01];

        let mut uplink_cfg = OpenMacConfig::default();
        uplink_cfg.mode = OperatingMode::Ap;
        uplink_cfg.channel = 6;
        uplink_cfg.ap_ssid[..6].copy_from_slice(b"uplink");
        uplink_cfg.ap_ssid_len = 6;
        uplink_cfg.ap_passphrase[..10].copy_from_slice(b"uplinkpass");
        uplink_cfg.ap_passphrase_len = 10;
        uplink_cfg.ap_auth_mode = AuthMode::Wpa2Psk;

        let mut dut_cfg = OpenMacConfig::default();
        dut_cfg.mode = OperatingMode::ApSta;
        dut_cfg.channel = 1;
        dut_cfg.sta_ssid[..6].copy_from_slice(b"uplink");
        dut_cfg.sta_ssid_len = 6;
        dut_cfg.sta_passphrase[..10].copy_from_slice(b"uplinkpass");
        dut_cfg.sta_passphrase_len = 10;
        dut_cfg.sta_auth_mode = AuthMode::Wpa2Psk;
        dut_cfg.ap_ssid[..8].copy_from_slice(b"repeater");
        dut_cfg.ap_ssid_len = 8;
        dut_cfg.ap_passphrase[..12].copy_from_slice(b"repeaterpass");
        dut_cfg.ap_passphrase_len = 12;
        dut_cfg.ap_auth_mode = AuthMode::Wpa2Psk;

        let mut client_cfg = OpenMacConfig::default();
        client_cfg.mode = OperatingMode::Sta;
        client_cfg.sta_ssid[..8].copy_from_slice(b"repeater");
        client_cfg.sta_ssid_len = 8;
        client_cfg.sta_passphrase[..12].copy_from_slice(b"repeaterpass");
        client_cfg.sta_passphrase_len = 12;
        client_cfg.sta_auth_mode = AuthMode::Wpa2Psk;

        let mut rt_uplink = std::boxed::Box::new(MacRuntime::empty());
        let mut io_uplink = SimIo::new(uplink_ap_mac, uplink_ap_mac, 1);
        rt_uplink.init(uplink_cfg, 1_000, &mut io_uplink);
        rt_uplink.start(1_000, &mut io_uplink);

        let mut rt_dut = std::boxed::Box::new(MacRuntime::empty());
        let mut io_dut = SimIo::new(dut_sta_mac, dut_ap_mac, 2);
        rt_dut.init(dut_cfg, 1_000, &mut io_dut);
        rt_dut.start(1_000, &mut io_dut);

        let mut rt_client = std::boxed::Box::new(MacRuntime::empty());
        let mut io_client = SimIo::new(client_sta_mac, client_sta_mac, 3);
        rt_client.init(client_cfg, 1_000, &mut io_client);
        rt_client.start(1_000, &mut io_client);

        let mut t = 2_000i64;
        rt_uplink.tick(t, &mut io_uplink);
        for tx in io_uplink.tx_queue.drain(..) {
            rt_dut.on_rx_frame(&tx.payload, &rx_meta(6), RxCryptoStatus::None, t, &mut io_dut);
        }
        rt_dut.handle_command(
            &MacCommand {
                kind: MacCommandKind::StaConnect,
                mode: OperatingMode::ApSta,
                channel: 0,
                bw: ChannelBandwidth::Bw20,
                mac: ZERO_MAC,
                reason_code: 0,
                active_scan: true,
            },
            None,
            t + 500,
            &mut io_dut,
        );

        for _ in 0..10 {
            t += 3_000;
            rt_uplink.tick(t, &mut io_uplink);
            rt_dut.tick(t, &mut io_dut);
            rt_client.tick(t, &mut io_client);

            for tx in io_uplink.tx_queue.drain(..).collect::<std::vec::Vec<_>>() {
                let (f, st) = encode_tx(&tx, &io_uplink);
                rt_dut.on_rx_frame(&f, &rx_meta(6), st, t, &mut io_dut);
            }
            for tx in io_dut.tx_queue.drain(..).collect::<std::vec::Vec<_>>() {
                let (f, st) = encode_tx(&tx, &io_dut);
                rt_uplink.on_rx_frame(&f, &rx_meta(6), st, t, &mut io_uplink);
                rt_client.on_rx_frame(&f, &rx_meta(6), st, t, &mut io_client);
            }
            for tx in io_client.tx_queue.drain(..).collect::<std::vec::Vec<_>>() {
                let (f, st) = encode_tx(&tx, &io_client);
                rt_dut.on_rx_frame(&f, &rx_meta(6), st, t, &mut io_dut);
            }
        }
        assert_eq!(rt_dut.sta().unwrap().state, StaState::Connected);
        assert_eq!(rt_dut.ap().unwrap().cfg.channel, 6);

        rt_client.handle_command(
            &MacCommand {
                kind: MacCommandKind::StaConnect,
                mode: OperatingMode::Sta,
                channel: 0,
                bw: ChannelBandwidth::Bw20,
                mac: ZERO_MAC,
                reason_code: 0,
                active_scan: true,
            },
            None,
            t + 500,
            &mut io_client,
        );
        for _ in 0..10 {
            t += 3_000;
            rt_dut.tick(t, &mut io_dut);
            rt_client.tick(t, &mut io_client);
            for tx in io_dut.tx_queue.drain(..).collect::<std::vec::Vec<_>>() {
                let (f, st) = encode_tx(&tx, &io_dut);
                rt_client.on_rx_frame(&f, &rx_meta(6), st, t, &mut io_client);
            }
            for tx in io_client.tx_queue.drain(..).collect::<std::vec::Vec<_>>() {
                let (f, st) = encode_tx(&tx, &io_client);
                rt_dut.on_rx_frame(&f, &rx_meta(6), st, t, &mut io_dut);
            }
        }
        assert_eq!(rt_client.sta().unwrap().state, StaState::Connected);
        assert_eq!(rt_dut.ap().unwrap().authorized_count(), 1);
        assert!(io_dut.hw_keys[0].is_some());
        assert!(io_dut.hw_keys[1].is_some());

        let eth_up = [
            uplink_ap_mac[0], uplink_ap_mac[1], uplink_ap_mac[2], uplink_ap_mac[3], uplink_ap_mac[4], uplink_ap_mac[5],
            dut_sta_mac[0], dut_sta_mac[1], dut_sta_mac[2], dut_sta_mac[3], dut_sta_mac[4], dut_sta_mac[5],
            0x08, 0x00, 1, 2, 3, 4,
        ];
        let eth_down = [
            client_sta_mac[0], client_sta_mac[1], client_sta_mac[2], client_sta_mac[3], client_sta_mac[4], client_sta_mac[5],
            dut_ap_mac[0], dut_ap_mac[1], dut_ap_mac[2], dut_ap_mac[3], dut_ap_mac[4], dut_ap_mac[5],
            0x08, 0x00, 5, 6, 7, 8,
        ];
        assert!(rt_dut.on_tx_netif(
            sys::rs_mac_interface_type_t::STA_1_MAC_INTERFACE_TYPE,
            &eth_up,
            t + 100,
            &mut io_dut
        ));
        assert!(rt_dut.on_tx_netif(
            sys::rs_mac_interface_type_t::AP_2_MAC_INTERFACE_TYPE,
            &eth_down,
            t + 200,
            &mut io_dut
        ));
        for _ in 0..3 {
            t += 3_000;
            rt_dut.tick(t, &mut io_dut);
            for tx in io_dut.tx_queue.drain(..).collect::<std::vec::Vec<_>>() {
                let (f, st) = encode_tx(&tx, &io_dut);
                rt_uplink.on_rx_frame(&f, &rx_meta(6), st, t, &mut io_uplink);
                rt_client.on_rx_frame(&f, &rx_meta(6), st, t, &mut io_client);
            }
        }
        assert_eq!(io_uplink.rx_eth.len(), 1);
        assert_eq!(io_uplink.rx_eth[0].1, eth_up);
        assert_eq!(io_client.rx_eth.len(), 1);
        assert_eq!(io_client.rx_eth[0].1, eth_down);

        publish_snapshot(&rt_dut);
        assert!(rs_mac_get_scan_ap_num() >= 1);
        let mut ap_rec = rs_wifi_scan_record_t::empty();
        assert!(unsafe { rs_mac_sta_get_ap_info(&mut ap_rec) });
        assert_eq!(ap_rec.channel, 6);
        assert_eq!(rs_mac_ap_get_sta_count(), 1);
        let mut mac_out = ZERO_MAC;
        let mut rssi_out = 0i8;
        assert!(unsafe { rs_mac_ap_get_sta_mac(0, mac_out.as_mut_ptr(), &mut rssi_out) });
        assert_eq!(mac_out, client_sta_mac);
        let mut ch_out = 0u8;
        let mut bw_out = sys::rs_chan_bw_t::RS_BW_20;
        assert!(unsafe { rs_mac_get_channel(&mut ch_out, &mut bw_out) });
        assert_eq!(ch_out, 6);

        rt_dut.handle_command(
            &MacCommand {
                kind: MacCommandKind::SetMode,
                mode: OperatingMode::Mesh,
                channel: 1,
                bw: ChannelBandwidth::Bw20,
                mac: ZERO_MAC,
                reason_code: 0,
                active_scan: false,
            },
            None,
            t + 5_000,
            &mut io_dut,
        );
        assert_eq!(io_dut.mode, OperatingMode::Mesh);
        assert_eq!(rt_dut.cfg.mode, OperatingMode::Mesh);
        assert!(rt_dut.mesh().is_some());
    }

    #[test]
    fn mac_runtime_mesh_mode_peering_and_netif_data() {
        let mac1 = [0x02, 0x00, 0x00, 0x00, 0xAA, 0x01];
        let mac2 = [0x02, 0x00, 0x00, 0x00, 0xAA, 0x02];

        let mut cfg = OpenMacConfig::default();
        cfg.mode = OperatingMode::Mesh;
        cfg.mesh_id[..12].copy_from_slice(b"openmac-mesh");
        cfg.mesh_id_len = 12;
        cfg.mesh_passphrase[..14].copy_from_slice(b"mesh-pass-test");
        cfg.mesh_passphrase_len = 14;
        cfg.mesh_sae_enable = true;
        cfg.mesh_h2e_enable = true;

        let mut rt1 = std::boxed::Box::new(MacRuntime::empty());
        let mut rt2 = std::boxed::Box::new(MacRuntime::empty());
        let mut io1 = SimIo::new(mac1, mac1, 10);
        let mut io2 = SimIo::new(mac2, mac2, 20);
        rt1.init(cfg.clone(), 1_000, &mut io1);
        rt2.init(cfg, 1_000, &mut io2);
        rt1.start(1_000, &mut io1);
        rt2.start(1_000, &mut io2);

        let mut t = 50_000i64;
        for _ in 0..12 {
            rt1.tick(t, &mut io1);
            rt2.tick(t, &mut io2);
            for tx in io1.tx_queue.drain(..).collect::<std::vec::Vec<_>>() {
                let (f, st) = encode_tx(&tx, &io1);
                rt2.on_rx_frame(&f, &rx_meta(1), st, t + 500, &mut io2);
            }
            for tx in io2.tx_queue.drain(..).collect::<std::vec::Vec<_>>() {
                let (f, st) = encode_tx(&tx, &io2);
                rt1.on_rx_frame(&f, &rx_meta(1), st, t + 500, &mut io1);
            }
            t += 120_000;
        }
        assert_eq!(rt1.mesh().unwrap().stats().estab_peers, 1);
        assert_eq!(rt2.mesh().unwrap().stats().estab_peers, 1);

        let eth = [
            mac2[0], mac2[1], mac2[2], mac2[3], mac2[4], mac2[5],
            mac1[0], mac1[1], mac1[2], mac1[3], mac1[4], mac1[5],
            0x08, 0x00, 0xca, 0xfe, 0xba, 0xbe,
        ];
        assert!(rt1.on_tx_netif(
            sys::rs_mac_interface_type_t::MESH_1_MAC_INTERFACE_TYPE,
            &eth,
            t,
            &mut io1
        ));
        for _ in 0..6 {
            t += 5_000;
            rt1.tick(t, &mut io1);
            rt2.tick(t, &mut io2);
            for tx in io1.tx_queue.drain(..).collect::<std::vec::Vec<_>>() {
                let (f, st) = encode_tx(&tx, &io1);
                rt2.on_rx_frame(&f, &rx_meta(1), st, t + 500, &mut io2);
            }
            for tx in io2.tx_queue.drain(..).collect::<std::vec::Vec<_>>() {
                let (f, st) = encode_tx(&tx, &io2);
                rt1.on_rx_frame(&f, &rx_meta(1), st, t + 500, &mut io1);
            }
        }
        assert_eq!(io2.rx_eth.len(), 1);
        assert_eq!(io2.rx_eth[0].0, sys::rs_mac_interface_type_t::MESH_1_MAC_INTERFACE_TYPE);
        assert_eq!(io2.rx_eth[0].1, eth);
    }

    #[test]
    fn set_channel_switches_immediately_when_unpeered_in_mesh_and_mesh_ap() {
        let sta_mac = [0x02, 0x00, 0x00, 0x00, 0xBB, 0x01];
        let ap_mac = [0x02, 0x00, 0x00, 0x00, 0xBB, 0x02];

        for mode in [OperatingMode::Mesh, OperatingMode::MeshAp] {
            let mut cfg = OpenMacConfig::default();
            cfg.mode = mode;
            cfg.channel = 11;
            cfg.mesh_id[..8].copy_from_slice(b"testmesh");
            cfg.mesh_id_len = 8;
            cfg.mesh_sae_enable = false;
            cfg.mesh_pmf_enable = false;
            cfg.ap_ssid[..6].copy_from_slice(b"testap");
            cfg.ap_ssid_len = 6;

            let mut rt = std::boxed::Box::new(MacRuntime::empty());
            let mut io = SimIo::new(sta_mac, ap_mac, 77);
            rt.init(cfg, 1_000, &mut io);
            rt.start(1_000, &mut io);
            assert_eq!(io.channel, 11);

            rt.handle_command(
                &MacCommand {
                    kind: MacCommandKind::SetChannel,
                    mode,
                    channel: 6,
                    bw: ChannelBandwidth::Bw20,
                    mac: ZERO_MAC,
                    reason_code: 0,
                    active_scan: false,
                },
                None,
                2_000,
                &mut io,
            );
            assert_eq!(io.channel, 6);
            assert_eq!(rt.mesh().unwrap().channel(), 6);
            if let Some(ap) = rt.ap() {
                assert_eq!(ap.cfg.channel, 6);
            }
        }
    }

    #[test]
    fn tx_sw_queue_buffers_burst_under_3_slot_backpressure_and_mgmt_bypasses() {
        struct SlotLimitedIo {
            inner: SimIo,
            inflight_data: usize,
            max_data_slots: usize,
            mgmt_tx_count: usize,
        }

        impl MacBackendIo for SlotLimitedIo {
            fn now_us(&self) -> i64 {
                self.inner.now_us()
            }
            fn fill_random(&mut self, out: &mut [u8]) -> Result<(), ()> {
                self.inner.fill_random(out)
            }
            fn tx_80211(&mut self, req: TxFrameRequest<'_>) -> Result<(), ()> {
                let is_data = !req.payload.is_empty() && (req.payload[0] & 0x0c) == 0x08;
                if is_data {
                    if self.inflight_data >= self.max_data_slots {
                        return Err(());
                    }
                    self.inflight_data += 1;
                } else {
                    self.mgmt_tx_count += 1;
                }
                self.inner.tx_80211(req)
            }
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
            fn rx_to_netif(
                &mut self,
                iface: sys::rs_mac_interface_type_t,
                eth: &[u8],
            ) -> Result<(), ()> {
                self.inner.rx_to_netif(iface, eth)
            }
            fn mark_iface_up(&mut self, i: sys::rs_mac_interface_type_t) {
                self.inner.mark_iface_up(i);
            }
            fn mark_iface_down(&mut self, i: sys::rs_mac_interface_type_t) {
                self.inner.mark_iface_down(i);
            }
            fn change_channel_ex(&mut self, ch: u8, bw: ChannelBandwidth) {
                self.inner.change_channel_ex(ch, bw);
            }
            fn set_operating_mode(&mut self, m: OperatingMode) {
                self.inner.set_operating_mode(m);
            }
            fn filters_set_scanning(&mut self, s: u8, a: &MacAddr) {
                self.inner.filters_set_scanning(s, a);
            }
            fn filters_set_client(&mut self, s: u8, a: &MacAddr, b: &MacAddr) {
                self.inner.filters_set_client(s, a, b);
            }
            fn filters_set_ap(&mut self, s: u8, b: &MacAddr) {
                self.inner.filters_set_ap(s, b);
            }
            fn filters_set_mesh(&mut self, s: u8, a: &MacAddr) {
                self.inner.filters_set_mesh(s, a);
            }
            fn hw_crypto_set_key(
                &mut self,
                slot: u8,
                mac: &MacAddr,
                c: KeyCipher,
                key: &[u8; 16],
                p: bool,
            ) -> bool {
                self.inner.hw_crypto_set_key(slot, mac, c, key, p)
            }
            fn hw_crypto_clear_key(&mut self, slot: u8) {
                self.inner.hw_crypto_clear_key(slot);
            }
            fn hw_ba_rx_setup(&mut self, p: &MacAddr, t: u8, s: u16, w: u8) -> bool {
                self.inner.hw_ba_rx_setup(p, t, s, w)
            }
            fn hw_ba_rx_teardown(&mut self, p: &MacAddr, t: u8) {
                self.inner.hw_ba_rx_teardown(p, t);
            }
            fn get_iface_mac(&self, i: sys::rs_mac_interface_type_t) -> MacAddr {
                self.inner.get_iface_mac(i)
            }
            fn post_wifi_event(&mut self, id: i32, d: &[u8]) {
                self.inner.post_wifi_event(id, d);
            }
            fn notify_coex_tbtt(&mut self) {
                self.inner.notify_coex_tbtt();
            }
            fn log(&self, l: u8, t: &str, m: &str) {
                self.inner.log(l, t, m);
            }
        }

        let mac1 = [0x02, 0x00, 0x00, 0x00, 0xCC, 0x01];
        let ap1 = [0x02, 0x00, 0x00, 0x00, 0xCC, 0x02];
        let mac2 = [0x02, 0x00, 0x00, 0x00, 0xCC, 0x03];

        let mut cfg1 = OpenMacConfig::default();
        cfg1.mode = OperatingMode::MeshAp;
        cfg1.channel = 11;
        cfg1.mesh_id[..8].copy_from_slice(b"txq-mesh");
        cfg1.mesh_id_len = 8;
        cfg1.mesh_passphrase[..12].copy_from_slice(b"txq-pass-123");
        cfg1.mesh_passphrase_len = 12;
        cfg1.ap_ssid[..6].copy_from_slice(b"txq-ap");
        cfg1.ap_ssid_len = 6;

        let mut cfg2 = cfg1.clone();
        cfg2.mode = OperatingMode::Mesh;
        cfg2.ampdu_enabled = false;

        let mut rt1 = std::boxed::Box::new(MacRuntime::empty());
        let mut rt2 = std::boxed::Box::new(MacRuntime::empty());
        let mut io1 = SlotLimitedIo {
            inner: SimIo::new(mac1, ap1, 101),
            inflight_data: 0,
            max_data_slots: 3,
            mgmt_tx_count: 0,
        };
        let mut io2 = SimIo::new(mac2, mac2, 202);
        rt1.init(cfg1, 1_000, &mut io1);
        rt2.init(cfg2, 1_000, &mut io2);
        rt1.start(1_000, &mut io1);
        rt2.start(1_000, &mut io2);

        let mut t = 50_000i64;
        for _ in 0..12 {
            rt1.tick(t, &mut io1);
            rt2.tick(t, &mut io2);
            for tx in io1.inner.tx_queue.drain(..).collect::<std::vec::Vec<_>>() {
                let (f, st) = encode_tx(&tx, &io1.inner);
                rt2.on_rx_frame(&f, &rx_meta(11), st, t + 500, &mut io2);
            }
            for tx in io2.tx_queue.drain(..).collect::<std::vec::Vec<_>>() {
                let (f, st) = encode_tx(&tx, &io2);
                rt1.on_rx_frame(&f, &rx_meta(11), st, t + 500, &mut io1);
            }
            t += 120_000;
        }
        assert_eq!(rt1.mesh().unwrap().stats().estab_peers, 1);

        // Warm up the HWMP path (`PREQ` -> `PREP`) with 1 probe frame so subsequent
        // unicast frames emit 802.11 Data frames synchronously on `on_tx_netif`.
        let warmup_eth = [
            mac2[0], mac2[1], mac2[2], mac2[3], mac2[4], mac2[5],
            mac1[0], mac1[1], mac1[2], mac1[3], mac1[4], mac1[5],
            0x08, 0x00, 0x00, 0x00, 0xFF, 0x00,
        ];
        assert!(rt1.on_tx_netif(
            sys::rs_mac_interface_type_t::MESH_1_MAC_INTERFACE_TYPE,
            &warmup_eth,
            t,
            &mut io1,
        ));
        for _ in 0..4 {
            t += 5_000;
            rt1.tick(t, &mut io1);
            rt2.tick(t, &mut io2);
            for tx in io1.inner.tx_queue.drain(..).collect::<std::vec::Vec<_>>() {
                let (f, st) = encode_tx(&tx, &io1.inner);
                rt2.on_rx_frame(&f, &rx_meta(11), st, t + 500, &mut io2);
            }
            for tx in io2.tx_queue.drain(..).collect::<std::vec::Vec<_>>() {
                let (f, st) = encode_tx(&tx, &io2);
                rt1.on_rx_frame(&f, &rx_meta(11), st, t + 500, &mut io1);
            }
        }
        assert_eq!(io2.rx_eth.len(), 1);
        io1.inner.tx_queue.clear();
        io1.inflight_data = 0;
        io2.rx_eth.clear();

        // Burst 12 unicast Ethernet frames while only 3 HW data TX slots exist.
        for seq_tag in 0u8..12 {
            let eth = [
                mac2[0], mac2[1], mac2[2], mac2[3], mac2[4], mac2[5],
                mac1[0], mac1[1], mac1[2], mac1[3], mac1[4], mac1[5],
                0x08, 0x00, 0xAA, 0x55, seq_tag, seq_tag ^ 0xFF,
            ];
            assert!(rt1.on_tx_netif(
                sys::rs_mac_interface_type_t::MESH_1_MAC_INTERFACE_TYPE,
                &eth,
                t,
                &mut io1,
            ));
        }

        // First 3 frames entered the 3 HW slots; frames 4..12 queued in `tx_sw_q_mesh` with 0 drops.
        assert_eq!(io1.inflight_data, 3);
        assert_eq!(io1.inner.tx_queue.len(), 3);
        assert_eq!(rt1.tx_sw_q_mesh.len(), 9);
        assert_eq!(rt1.tx_sw_q_mesh.dropped(), 0);
        assert!(rt1.tx_pending());

        // Management frames (e.g. scheduled beacons on tick) bypass `tx_sw_q_mesh` even while
        // all 3 data slots are occupied and 9 data frames are queued.
        let mgmt_before = io1.mgmt_tx_count;
        t += 120_000;
        rt1.tick(t, &mut io1);
        assert!(
            io1.mgmt_tx_count > mgmt_before,
            "management frames must bypass full data queue"
        );
        assert_eq!(rt1.tx_sw_q_mesh.len(), 9);

        // Drain all 12 data frames one completion at a time and verify strict FIFO delivery
        // (both sequence order and CCMP PN monotonicity accepted cleanly by `rt2`).
        let mut delivered_tags = std::vec::Vec::new();
        while io1.inflight_data > 0 || !rt1.tx_sw_q_mesh.is_empty() {
            // Deliver all currently emitted frames from `io1.inner.tx_queue` to `rt2`.
            let pending = io1.inner.tx_queue.drain(..).collect::<std::vec::Vec<_>>();
            for tx in pending {
                let is_data = !tx.payload.is_empty() && (tx.payload[0] & 0x0c) == 0x08;
                let (f, st) = encode_tx(&tx, &io1.inner);
                rt2.on_rx_frame(&f, &rx_meta(11), st, t + 100, &mut io2);
                if is_data {
                    io1.inflight_data -= 1;
                    let status = TxOutcome {
                        peer_mac: mac2,
                        rate: tx.rate,
                        flags: tx.flags,
                        retry_count: 0,
                        acked: true,
                        tx_ctx: 0,
                    };
                    t += 200;
                    rt1.on_tx_status(&status, t, &mut io1);
                }
            }
        }

        assert_eq!(rt1.tx_sw_q_mesh.len(), 0);
        assert_eq!(rt1.tx_sw_q_mesh.dropped(), 0);
        assert!(!rt1.tx_pending());
        assert_eq!(rt2.mesh().unwrap().stats().fwd.rx_decrypt_errors, 0);
        assert_eq!(io2.rx_eth.len(), 12);
        for (_, eth) in &io2.rx_eth {
            delivered_tags.push(eth[16]);
        }
        assert_eq!(delivered_tags, (0u8..12).collect::<std::vec::Vec<u8>>());
    }

    #[test]
    fn tx_sw_q_ap_parks_on_pm1_without_blocking_mesh_and_drains_ahead_of_ps_pool() {
        struct SlotLimitedIo {
            inner: SimIo,
            inflight_data: usize,
            max_data_slots: usize,
        }

        impl MacBackendIo for SlotLimitedIo {
            fn now_us(&self) -> i64 {
                self.inner.now_us()
            }
            fn fill_random(&mut self, out: &mut [u8]) -> Result<(), ()> {
                self.inner.fill_random(out)
            }
            fn tx_80211(&mut self, req: TxFrameRequest<'_>) -> Result<(), ()> {
                let is_data = !req.payload.is_empty() && (req.payload[0] & 0x0c) == 0x08;
                if is_data {
                    if self.inflight_data >= self.max_data_slots {
                        return Err(());
                    }
                    self.inflight_data += 1;
                }
                self.inner.tx_80211(req)
            }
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
            fn rx_to_netif(
                &mut self,
                iface: sys::rs_mac_interface_type_t,
                eth: &[u8],
            ) -> Result<(), ()> {
                self.inner.rx_to_netif(iface, eth)
            }
            fn mark_iface_up(&mut self, i: sys::rs_mac_interface_type_t) {
                self.inner.mark_iface_up(i);
            }
            fn mark_iface_down(&mut self, i: sys::rs_mac_interface_type_t) {
                self.inner.mark_iface_down(i);
            }
            fn change_channel_ex(&mut self, ch: u8, bw: ChannelBandwidth) {
                self.inner.change_channel_ex(ch, bw);
            }
            fn set_operating_mode(&mut self, m: OperatingMode) {
                self.inner.set_operating_mode(m);
            }
            fn filters_set_scanning(&mut self, s: u8, a: &MacAddr) {
                self.inner.filters_set_scanning(s, a);
            }
            fn filters_set_client(&mut self, s: u8, a: &MacAddr, b: &MacAddr) {
                self.inner.filters_set_client(s, a, b);
            }
            fn filters_set_ap(&mut self, s: u8, b: &MacAddr) {
                self.inner.filters_set_ap(s, b);
            }
            fn filters_set_mesh(&mut self, s: u8, a: &MacAddr) {
                self.inner.filters_set_mesh(s, a);
            }
            fn hw_crypto_set_key(
                &mut self,
                slot: u8,
                mac: &MacAddr,
                c: KeyCipher,
                key: &[u8; 16],
                p: bool,
            ) -> bool {
                self.inner.hw_crypto_set_key(slot, mac, c, key, p)
            }
            fn hw_crypto_clear_key(&mut self, slot: u8) {
                self.inner.hw_crypto_clear_key(slot);
            }
            fn hw_ba_rx_setup(&mut self, p: &MacAddr, t: u8, s: u16, w: u8) -> bool {
                self.inner.hw_ba_rx_setup(p, t, s, w)
            }
            fn hw_ba_rx_teardown(&mut self, p: &MacAddr, t: u8) {
                self.inner.hw_ba_rx_teardown(p, t);
            }
            fn get_iface_mac(&self, i: sys::rs_mac_interface_type_t) -> MacAddr {
                self.inner.get_iface_mac(i)
            }
            fn post_wifi_event(&mut self, id: i32, d: &[u8]) {
                self.inner.post_wifi_event(id, d);
            }
            fn notify_coex_tbtt(&mut self) {
                self.inner.notify_coex_tbtt();
            }
            fn log(&self, l: u8, t: &str, m: &str) {
                self.inner.log(l, t, m);
            }
        }

        let mac1 = [0x02, 0x00, 0x00, 0x00, 0xDD, 0x01];
        let ap1 = [0x02, 0x00, 0x00, 0x00, 0xDD, 0x02];
        let mac2 = [0x02, 0x00, 0x00, 0x00, 0xDD, 0x03];
        let sta_mac = [0x02, 0x00, 0x00, 0x00, 0xDD, 0x04];

        let mut cfg1 = OpenMacConfig::default();
        cfg1.mode = OperatingMode::MeshAp;
        cfg1.channel = 11;
        cfg1.mesh_id[..8].copy_from_slice(b"psq-mesh");
        cfg1.mesh_id_len = 8;
        cfg1.mesh_passphrase[..12].copy_from_slice(b"psq-pass-123");
        cfg1.mesh_passphrase_len = 12;
        cfg1.ap_ssid[..6].copy_from_slice(b"psq-ap");
        cfg1.ap_ssid_len = 6;
        cfg1.ap_passphrase[..12].copy_from_slice(b"ap-wpa2-pass");
        cfg1.ap_passphrase_len = 12;
        cfg1.ap_auth_mode = AuthMode::Wpa2Psk;

        let mut cfg2 = cfg1.clone();
        cfg2.mode = OperatingMode::Mesh;
        cfg2.ampdu_enabled = false;

        let mut client_cfg = OpenMacConfig::default();
        client_cfg.mode = OperatingMode::Sta;
        client_cfg.channel = 11;
        client_cfg.ampdu_enabled = false;
        // Non-HT client: the MeshAp AP now initiates an ADDBA exchange with
        // HT-capable clients at authorization (DL A-MPDU), and a real client
        // stack answers it — which would route the DL frames below through the
        // A-MPDU collector instead of the single-MPDU TX path this test pins
        // (HW-slot limiting + tx_sw_q_ap parking + PS-pool drain ordering).
        // With no HT caps the AP never initiates ADDBA, so the client exercises
        // the legacy single-MPDU flow exactly as before.
        client_cfg.ht_enabled = false;
        client_cfg.sta_ssid[..6].copy_from_slice(b"psq-ap");
        client_cfg.sta_ssid_len = 6;
        client_cfg.sta_passphrase[..12].copy_from_slice(b"ap-wpa2-pass");
        client_cfg.sta_passphrase_len = 12;
        client_cfg.sta_auth_mode = AuthMode::Wpa2Psk;

        let mut rt1 = std::boxed::Box::new(MacRuntime::empty());
        let mut rt2 = std::boxed::Box::new(MacRuntime::empty());
        let mut rt_client = std::boxed::Box::new(MacRuntime::empty());
        let mut io1 = SlotLimitedIo {
            inner: SimIo::new(mac1, ap1, 111),
            inflight_data: 0,
            max_data_slots: 3,
        };
        let mut io2 = SimIo::new(mac2, mac2, 222);
        let mut io_client = SimIo::new(sta_mac, sta_mac, 333);

        rt1.init(cfg1, 1_000, &mut io1);
        rt2.init(cfg2, 1_000, &mut io2);
        rt_client.init(client_cfg, 1_000, &mut io_client);
        rt1.start(1_000, &mut io1);
        rt2.start(1_000, &mut io2);
        rt_client.start(1_000, &mut io_client);

        // 1) Peer `rt1` <-> `rt2` over 802.11s SAE.
        let mut t = 50_000i64;
        for _ in 0..12 {
            rt1.tick(t, &mut io1);
            rt2.tick(t, &mut io2);
            for tx in io1.inner.tx_queue.drain(..).collect::<std::vec::Vec<_>>() {
                let is_data = !tx.payload.is_empty() && (tx.payload[0] & 0x0c) == 0x08;
                if is_data && io1.inflight_data > 0 {
                    io1.inflight_data -= 1;
                }
                let (f, st) = encode_tx(&tx, &io1.inner);
                rt2.on_rx_frame(&f, &rx_meta(11), st, t + 500, &mut io2);
            }
            for tx in io2.tx_queue.drain(..).collect::<std::vec::Vec<_>>() {
                let (f, st) = encode_tx(&tx, &io2);
                rt1.on_rx_frame(&f, &rx_meta(11), st, t + 500, &mut io1);
            }
            t += 120_000;
        }
        assert_eq!(rt1.mesh().unwrap().stats().estab_peers, 1);

        // 2) Connect WPA2-PSK `rt_client` to `rt1`'s SoftAP.
        // Deliver a SoftAP beacon first so `rt_client` discovers `psq-ap` on channel 11.
        t += 50_000;
        rt1.tick(t, &mut io1);
        for tx in io1.inner.tx_queue.drain(..).collect::<std::vec::Vec<_>>() {
            let is_data = !tx.payload.is_empty() && (tx.payload[0] & 0x0c) == 0x08;
            if is_data && io1.inflight_data > 0 {
                io1.inflight_data -= 1;
            }
            let (f, st) = encode_tx(&tx, &io1.inner);
            rt_client.on_rx_frame(&f, &rx_meta(11), st, t + 100, &mut io_client);
        }
        rt_client.handle_command(
            &MacCommand {
                kind: MacCommandKind::StaConnect,
                mode: OperatingMode::Sta,
                channel: 0,
                bw: ChannelBandwidth::Bw20,
                mac: ZERO_MAC,
                reason_code: 0,
                active_scan: true,
            },
            None,
            t + 500,
            &mut io_client,
        );
        for _ in 0..12 {
            t += 4_000;
            rt1.tick(t, &mut io1);
            rt_client.tick(t, &mut io_client);
            for tx in io1.inner.tx_queue.drain(..).collect::<std::vec::Vec<_>>() {
                let is_data = !tx.payload.is_empty() && (tx.payload[0] & 0x0c) == 0x08;
                if is_data && io1.inflight_data > 0 {
                    io1.inflight_data -= 1;
                }
                let (f, st) = encode_tx(&tx, &io1.inner);
                rt_client.on_rx_frame(&f, &rx_meta(11), st, t + 200, &mut io_client);
            }
            for tx in io_client.tx_queue.drain(..).collect::<std::vec::Vec<_>>() {
                let (f, st) = encode_tx(&tx, &io_client);
                rt1.on_rx_frame(&f, &rx_meta(11), st, t + 200, &mut io1);
            }
        }
        assert_eq!(rt_client.sta().unwrap().state, StaState::Connected);
        assert_eq!(rt1.ap().unwrap().authorized_count(), 1);

        // 3) Warm up HWMP path (`PREQ` -> `PREP`) between `rt1` and `rt2`.
        let warmup_eth = [
            mac2[0], mac2[1], mac2[2], mac2[3], mac2[4], mac2[5],
            mac1[0], mac1[1], mac1[2], mac1[3], mac1[4], mac1[5],
            0x08, 0x00, 0x00, 0x00, 0xFE, 0x00,
        ];
        assert!(rt1.on_tx_netif(
            sys::rs_mac_interface_type_t::MESH_1_MAC_INTERFACE_TYPE,
            &warmup_eth,
            t,
            &mut io1,
        ));
        for _ in 0..4 {
            t += 5_000;
            rt1.tick(t, &mut io1);
            rt2.tick(t, &mut io2);
            for tx in io1.inner.tx_queue.drain(..).collect::<std::vec::Vec<_>>() {
                let is_data = !tx.payload.is_empty() && (tx.payload[0] & 0x0c) == 0x08;
                if is_data && io1.inflight_data > 0 {
                    io1.inflight_data -= 1;
                }
                let (f, st) = encode_tx(&tx, &io1.inner);
                rt2.on_rx_frame(&f, &rx_meta(11), st, t + 500, &mut io2);
            }
            for tx in io2.tx_queue.drain(..).collect::<std::vec::Vec<_>>() {
                let (f, st) = encode_tx(&tx, &io2);
                rt1.on_rx_frame(&f, &rx_meta(11), st, t + 500, &mut io1);
            }
        }
        assert_eq!(io2.rx_eth.len(), 1);
        io1.inner.tx_queue.clear();
        io1.inflight_data = 0;
        io2.rx_eth.clear();
        io_client.rx_eth.clear();

        // 4) Send 6 download frames (0..6) to awake `sta_mac` while 3 HW data slots exist:
        //    frames 0..3 enter HW TX slots; frames 3..6 sit pre-encrypted in `tx_sw_q_ap`.
        let make_ap_eth = |tag: u8| -> [u8; 18] {
            [
                sta_mac[0], sta_mac[1], sta_mac[2], sta_mac[3], sta_mac[4], sta_mac[5],
                ap1[0], ap1[1], ap1[2], ap1[3], ap1[4], ap1[5],
                0x08, 0x00, 0xCA, 0xFE, tag, tag ^ 0x5A,
            ]
        };
        for tag in 0u8..6 {
            assert!(rt1.on_tx_netif(
                sys::rs_mac_interface_type_t::AP_2_MAC_INTERFACE_TYPE,
                &make_ap_eth(tag),
                t + tag as i64,
                &mut io1,
            ));
        }
        assert_eq!(io1.inflight_data, 3);
        assert_eq!(rt1.tx_sw_q_ap.len(), 3);
        assert!(rt1.tx_pending());

        // 5) `sta_mac` enters power-save (`PM=1`), then 3 more download frames (6..9) arrive
        //    (buffered unencrypted in `ap.ps_pool`). Complete the 3 in-flight HW slots (0..3).
        let make_qos_null = |pm: bool| -> [u8; 26] {
            let mut f = [0u8; 26];
            f[0] = (crate::frame::FC_TYPE_DATA << 2) | (crate::frame::FC_STYPE_QOS_NULL << 4);
            f[1] = 0x01 | if pm { 0x10 } else { 0x00 };
            f[4..10].copy_from_slice(&ap1);
            f[10..16].copy_from_slice(&sta_mac);
            f[16..22].copy_from_slice(&ap1);
            f
        };
        t += 1_000;
        rt1.on_rx_frame(
            &make_qos_null(true),
            &rx_meta(11),
            RxCryptoStatus::None,
            t,
            &mut io1,
        );
        assert!(rt1.ap().unwrap().is_ap_client_sleeping(&sta_mac));

        for tag in 6u8..9 {
            assert!(rt1.on_tx_netif(
                sys::rs_mac_interface_type_t::AP_2_MAC_INTERFACE_TYPE,
                &make_ap_eth(tag),
                t + 100 + tag as i64,
                &mut io1,
            ));
        }
        assert_eq!(rt1.ap().unwrap().ps_queued_for_mac(&sta_mac), 3);

        // Deliver in-flight frames 0..3 to `rt_client` and free all 3 HW slots:
        // frames 3..6 in `tx_sw_q_ap` MUST remain parked without transmitting into dead air!
        let inflight_ap = io1.inner.tx_queue.drain(..).collect::<std::vec::Vec<_>>();
        assert_eq!(inflight_ap.len(), 3);
        for tx in inflight_ap {
            let (f, st) = encode_tx(&tx, &io1.inner);
            rt_client.on_rx_frame(&f, &rx_meta(11), st, t + 300, &mut io_client);
            io1.inflight_data -= 1;
            t += 200;
            rt1.on_tx_status(
                &TxOutcome {
                    peer_mac: sta_mac,
                    rate: tx.rate,
                    flags: tx.flags,
                    retry_count: 0,
                    acked: true,
                    tx_ctx: 0,
                },
                t,
                &mut io1,
            );
        }
        assert_eq!(io1.inflight_data, 0);
        assert!(
            io1.inner.tx_queue.is_empty(),
            "sleeping client frames in tx_sw_q_ap must NOT transmit into dead air"
        );
        assert_eq!(rt1.tx_sw_q_ap.len(), 3);
        assert!(
            !rt1.tx_pending(),
            "sleeping parked tx_sw_q_ap frames must not spin tx_pending()"
        );
        assert_ne!(
            rt1.ap().unwrap().external_tim_mask,
            0,
            "external_tim_mask must advertise parked tx_sw_q_ap frames"
        );

        // 6) Cross-VIF HoL check: burst 5 Mesh frames (100..105) to `rt2` while `sta_mac` sleeps.
        //    `tx_sw_q_mesh` must drain all 5 cleanly without waiting on `tx_sw_q_ap`!
        for seq_tag in 100u8..105 {
            let eth = [
                mac2[0], mac2[1], mac2[2], mac2[3], mac2[4], mac2[5],
                mac1[0], mac1[1], mac1[2], mac1[3], mac1[4], mac1[5],
                0x08, 0x00, 0xBB, 0x66, seq_tag, seq_tag ^ 0xFF,
            ];
            assert!(rt1.on_tx_netif(
                sys::rs_mac_interface_type_t::MESH_1_MAC_INTERFACE_TYPE,
                &eth,
                t + seq_tag as i64,
                &mut io1,
            ));
        }
        assert_eq!(io1.inflight_data, 3);
        assert_eq!(rt1.tx_sw_q_mesh.len(), 2);
        assert!(rt1.tx_pending());

        while io1.inflight_data > 0 || !rt1.tx_sw_q_mesh.is_empty() {
            let pending = io1.inner.tx_queue.drain(..).collect::<std::vec::Vec<_>>();
            for tx in pending {
                let is_data = !tx.payload.is_empty() && (tx.payload[0] & 0x0c) == 0x08;
                let (f, st) = encode_tx(&tx, &io1.inner);
                rt2.on_rx_frame(&f, &rx_meta(11), st, t + 100, &mut io2);
                if is_data {
                    io1.inflight_data -= 1;
                    t += 200;
                    rt1.on_tx_status(
                        &TxOutcome {
                            peer_mac: mac2,
                            rate: tx.rate,
                            flags: tx.flags,
                            retry_count: 0,
                            acked: true,
                            tx_ctx: 0,
                        },
                        t,
                        &mut io1,
                    );
                }
            }
        }
        assert_eq!(io2.rx_eth.len(), 5);
        let mesh_tags: std::vec::Vec<u8> = io2.rx_eth.iter().map(|(_, e)| e[16]).collect();
        assert_eq!(mesh_tags, std::vec![100, 101, 102, 103, 104]);
        assert_eq!(
            rt1.tx_sw_q_ap.len(),
            3,
            "parked AP frames must remain untouched while Mesh drains"
        );
        assert!(!rt1.tx_pending());

        // 7) PS-Poll while still PM=1: MUST pop frame 3 from `tx_sw_q_ap` (NOT frame 6 from `ps_pool`),
        //    set `MoreData` (bit 5 of FC1), and preserve CCMP MIC validity!
        let mut psp_buf = [0u8; 32];
        let psp_len = {
            let mut w = crate::frame::BufWriter::new(&mut psp_buf);
            crate::frame::ControlFrame::ps_poll(1, ap1, sta_mac)
                .write(&mut w)
                .unwrap();
            w.len()
        };
        t += 500;
        rt1.on_rx_frame(
            &psp_buf[..psp_len],
            &rx_meta(11),
            RxCryptoStatus::None,
            t,
            &mut io1,
        );
        assert_eq!(rt1.tx_sw_q_ap.len(), 2);
        assert_eq!(rt1.ap().unwrap().ps_queued_for_mac(&sta_mac), 3);
        assert_eq!(io1.inner.tx_queue.len(), 1);
        {
            let psp_tx = io1.inner.tx_queue.remove(0);
            assert_ne!(
                psp_tx.payload[1] & 0x20,
                0,
                "PS-Poll response from tx_sw_q_ap must set MoreData while backlog remains"
            );
            let (f, st) = encode_tx(&psp_tx, &io1.inner);
            rt_client.on_rx_frame(&f, &rx_meta(11), st, t + 100, &mut io_client);
            io1.inflight_data -= 1;
            t += 200;
            rt1.on_tx_status(
                &TxOutcome {
                    peer_mac: sta_mac,
                    rate: psp_tx.rate,
                    flags: psp_tx.flags,
                    retry_count: 0,
                    acked: true,
                    tx_ctx: 0,
                },
                t,
                &mut io1,
            );
        }
        assert_eq!(io_client.rx_eth.len(), 4);
        assert_eq!(io_client.rx_eth[3].1[16], 3);

        // 8) Wake with `PM=0`: frames 4, 5 (`tx_sw_q_ap`) MUST emit strictly BEFORE frames 6, 7, 8 (`ps_pool`)!
        t += 500;
        rt1.on_rx_frame(
            &make_qos_null(false),
            &rx_meta(11),
            RxCryptoStatus::None,
            t,
            &mut io1,
        );
        while io1.inflight_data > 0
            || !rt1.tx_sw_q_ap.is_empty()
            || rt1.ap().unwrap().ps_queued_for_mac(&sta_mac) > 0
        {
            let pending = io1.inner.tx_queue.drain(..).collect::<std::vec::Vec<_>>();
            if pending.is_empty() {
                t += 1_000;
                rt1.tick(t, &mut io1);
                continue;
            }
            for tx in pending {
                let is_data = !tx.payload.is_empty() && (tx.payload[0] & 0x0c) == 0x08;
                let (f, st) = encode_tx(&tx, &io1.inner);
                rt_client.on_rx_frame(&f, &rx_meta(11), st, t + 100, &mut io_client);
                if is_data {
                    io1.inflight_data -= 1;
                    t += 200;
                    rt1.on_tx_status(
                        &TxOutcome {
                            peer_mac: sta_mac,
                            rate: tx.rate,
                            flags: tx.flags,
                            retry_count: 0,
                            acked: true,
                            tx_ctx: 0,
                        },
                        t,
                        &mut io1,
                    );
                }
            }
        }

        assert_eq!(rt1.tx_sw_q_ap.len(), 0);
        assert_eq!(rt1.ap().unwrap().ps_queued_for_mac(&sta_mac), 0);
        assert_eq!(rt1.ap().unwrap().external_tim_mask, 0);
        assert_eq!(rt_client.sta().unwrap().stats.rx_decrypt_errors, 0);
        let ap_tags: std::vec::Vec<u8> = io_client.rx_eth.iter().map(|(_, e)| e[16]).collect();
        assert_eq!(ap_tags, (0u8..9).collect::<std::vec::Vec<u8>>());

        // 9) Disconnect / deauth purges any parked `tx_sw_q_ap` frames and clears `external_tim_mask`.
        io1.inflight_data = io1.max_data_slots;
        assert!(rt1.on_tx_netif(
            sys::rs_mac_interface_type_t::AP_2_MAC_INTERFACE_TYPE,
            &make_ap_eth(99),
            t + 500,
            &mut io1,
        ));
        assert_eq!(rt1.tx_sw_q_ap.len(), 1);
        rt1.handle_command(
            &MacCommand {
                kind: MacCommandKind::DeauthSta,
                mode: OperatingMode::MeshAp,
                channel: 11,
                bw: ChannelBandwidth::Bw20,
                mac: sta_mac,
                reason_code: 3,
                active_scan: false,
            },
            None,
            t + 1_000,
            &mut io1,
        );
        assert_eq!(rt1.tx_sw_q_ap.len(), 0);
        assert_eq!(rt1.ap().unwrap().external_tim_mask, 0);
    }

    #[test]
    fn queued_backend_tx_ampdu_batch_parks_sleeping_ap_client_and_respects_fifo() {
        struct BatchMockIo {
            allow_single: bool,
            ampdu_batches: usize,
            single_txs: std::vec::Vec<std::vec::Vec<u8>>,
        }
        impl MacBackendIo for BatchMockIo {
            fn now_us(&self) -> i64 { 0 }
            fn fill_random(&mut self, out: &mut [u8]) -> Result<(), ()> { out.fill(0x5a); Ok(()) }
            fn tx_80211(&mut self, req: TxFrameRequest<'_>) -> Result<(), ()> {
                if self.allow_single {
                    self.single_txs.push(req.payload.to_vec());
                    Ok(())
                } else {
                    Err(())
                }
            }
            fn tx_ampdu_batch(&mut self, _: &[TxFrameRequest<'_>], _: u8, _: u8, _: u8, _: u32, _: usize) -> Result<(), ()> {
                self.ampdu_batches += 1;
                Ok(())
            }
            fn rx_to_netif(&mut self, _: sys::rs_mac_interface_type_t, _: &[u8]) -> Result<(), ()> { Ok(()) }
            fn mark_iface_up(&mut self, _: sys::rs_mac_interface_type_t) {}
            fn mark_iface_down(&mut self, _: sys::rs_mac_interface_type_t) {}
            fn change_channel_ex(&mut self, _: u8, _: ChannelBandwidth) {}
            fn set_operating_mode(&mut self, _: OperatingMode) {}
            fn filters_set_scanning(&mut self, _: u8, _: &MacAddr) {}
            fn filters_set_client(&mut self, _: u8, _: &MacAddr, _: &MacAddr) {}
            fn filters_set_ap(&mut self, _: u8, _: &MacAddr) {}
            fn filters_set_mesh(&mut self, _: u8, _: &MacAddr) {}
            fn hw_crypto_set_key(&mut self, _: u8, _: &MacAddr, _: KeyCipher, _: &[u8; 16], _: bool) -> bool { false }
            fn hw_crypto_clear_key(&mut self, _: u8) {}
            fn hw_ba_rx_setup(&mut self, _: &MacAddr, _: u8, _: u16, _: u8) -> bool { true }
            fn hw_ba_rx_teardown(&mut self, _: &MacAddr, _: u8) {}
            fn get_iface_mac(&self, _: sys::rs_mac_interface_type_t) -> MacAddr { ZERO_MAC }
            fn post_wifi_event(&mut self, _: i32, _: &[u8]) {}
            fn notify_coex_tbtt(&mut self) {}
            fn log(&self, _: u8, _: &str, _: &str) {}
        }

        use crate::types::RS_CRYPTO_KEY_SLOT_NONE_U8;

        let ap_mac: MacAddr = [0x02, 0x11, 0x22, 0x33, 0x44, 0x09];
        let sta_mac: MacAddr = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x01];
        let mut sleep_tbl = ApClientSleepTable::inactive();
        sleep_tbl.active = true;
        sleep_tbl.ap_mac = ap_mac;
        sleep_tbl.auth_macs[0] = sta_mac;
        sleep_tbl.sleeping_mask = 1; // PM=1 sleeping client

        let mut f1 = [0u8; 32];
        let mut f2 = [0u8; 32];
        for (i, f) in [&mut f1, &mut f2].into_iter().enumerate() {
            f[0] = 0x88;
            f[1] = 0x42;
            f[4..10].copy_from_slice(&sta_mac);
            f[10..16].copy_from_slice(&ap_mac);
            f[24] = (i as u8) + 1;
        }
        let reqs = [
            TxFrameRequest {
                payload: &f1,
                rate: 0x1d,
                flags: (sys::RS_TX_FLAG_AMPDU | sys::RS_TX_FLAG_REPORT_STATUS) as u8,
                crypto_key_slot: RS_CRYPTO_KEY_SLOT_NONE_U8,
                tid: 0,
                tx_retries_limit: 7,
                tx_ctx: 0,
            },
            TxFrameRequest {
                payload: &f2,
                rate: 0x1d,
                flags: (sys::RS_TX_FLAG_AMPDU | sys::RS_TX_FLAG_REPORT_STATUS) as u8,
                crypto_key_slot: RS_CRYPTO_KEY_SLOT_NONE_U8,
                tid: 0,
                tx_retries_limit: 7,
                tx_ctx: 0,
            },
        ];

        let mut q_mesh = TxSwQueue::empty();
        let mut q_ap = TxSwQueue::empty();
        let mut inner = BatchMockIo {
            allow_single: true,
            ampdu_batches: 0,
            single_txs: std::vec::Vec::new(),
        };

        // 1) Sleeping client (`PM=1`): `tx_ampdu_batch` MUST return `Err(())` so `TxAmpduCollector`
        //    holds the batch intact rather than stripping `RS_TX_FLAG_AMPDU` and poisoning `q_ap`!
        {
            let mut qio = QueuedBackendIo::new(&mut inner, &mut q_mesh, &mut q_ap, sleep_tbl, 1000);
            assert!(qio
                .tx_ampdu_batch(&reqs, 0, sys::RS_TX_FLAG_AMPDU as u8, RS_CRYPTO_KEY_SLOT_NONE_U8, 0x1d, 0)
                .is_err());
        }
        assert_eq!(inner.ampdu_batches, 0);
        assert_eq!(q_ap.len(), 0, "tx_ampdu_batch must never unpack subframes into q_ap");

        // 2) Awake client (`sleeping_mask = 0`) with 1 pre-existing frame in `q_ap` while HW slots
        //    are busy (`allow_single = false`): `tx_ampdu_batch` returns `Err(())` (does NOT append
        //    stripped single-MPDUs into `q_ap`), preserving `q_ap.len() == 1`!
        sleep_tbl.sleeping_mask = 0;
        inner.allow_single = false;
        let mut f0 = f1;
        f0[24] = 0;
        {
            let mut qio = QueuedBackendIo::new(&mut inner, &mut q_mesh, &mut q_ap, sleep_tbl, 1500);
            assert!(qio
                .tx_80211(TxFrameRequest {
                    payload: &f0,
                    rate: 0x1d,
                    flags: sys::RS_TX_FLAG_REPORT_STATUS as u8,
                    crypto_key_slot: RS_CRYPTO_KEY_SLOT_NONE_U8,
                    tid: 0,
                    tx_retries_limit: 7,
                    tx_ctx: 0,
                })
                .is_ok());
            assert!(qio
                .tx_ampdu_batch(&reqs, 0, sys::RS_TX_FLAG_AMPDU as u8, RS_CRYPTO_KEY_SLOT_NONE_U8, 0x1d, 0)
                .is_err());
        }
        assert_eq!(inner.ampdu_batches, 0);
        assert_eq!(q_ap.len(), 1, "blocked tx_ampdu_batch must not inflate q_ap");

        // 3) Once HW slots open (`allow_single = true`), that 1 `q_ap` frame drains first, and
        //    `tx_ampdu_batch` immediately transmits the full A-MPDU batch intact!
        inner.allow_single = true;
        {
            let mut qio = QueuedBackendIo::new(&mut inner, &mut q_mesh, &mut q_ap, sleep_tbl, 3000);
            assert!(qio
                .tx_ampdu_batch(&reqs, 0, sys::RS_TX_FLAG_AMPDU as u8, RS_CRYPTO_KEY_SLOT_NONE_U8, 0x1d, 0)
                .is_ok());
        }
        assert_eq!(q_ap.len(), 0);
        assert_eq!(
            inner.single_txs.iter().map(|p| p[24]).collect::<std::vec::Vec<u8>>(),
            std::vec![0]
        );
        assert_eq!(inner.ampdu_batches, 1);
    }

    #[test]
    fn mesh_ap_pm1_preserves_8_subframe_ampdu_batch_tim_and_purges_on_disconnect() {
        struct AmpduTrackIo {
            inner: SimIo,
            busy_hw: bool,
            ampdu_batch_sizes: std::vec::Vec<usize>,
            single_data_count: usize,
        }
        impl MacBackendIo for AmpduTrackIo {
            fn now_us(&self) -> i64 { self.inner.now_us() }
            fn fill_random(&mut self, out: &mut [u8]) -> Result<(), ()> { self.inner.fill_random(out) }
            fn tx_80211(&mut self, req: TxFrameRequest<'_>) -> Result<(), ()> {
                let is_data = !req.payload.is_empty() && (req.payload[0] & 0x0c) == 0x08;
                if is_data && self.busy_hw {
                    return Err(());
                }
                if is_data {
                    self.single_data_count += 1;
                }
                self.inner.tx_80211(req)
            }
            fn tx_ampdu_batch(
                &mut self,
                requests: &[TxFrameRequest<'_>],
                tid: u8,
                flags: u8,
                crypto_key_slot: u8,
                rate: u32,
                tx_ctx: usize,
            ) -> Result<(), ()> {
                if self.busy_hw {
                    return Err(());
                }
                assert_ne!(flags & (sys::RS_TX_FLAG_AMPDU as u8), 0);
                self.ampdu_batch_sizes.push(requests.len());
                self.inner
                    .tx_ampdu_batch(requests, tid, flags, crypto_key_slot, rate, tx_ctx)
            }
            fn rx_to_netif(&mut self, iface: sys::rs_mac_interface_type_t, eth: &[u8]) -> Result<(), ()> {
                self.inner.rx_to_netif(iface, eth)
            }
            fn mark_iface_up(&mut self, iface: sys::rs_mac_interface_type_t) { self.inner.mark_iface_up(iface); }
            fn mark_iface_down(&mut self, iface: sys::rs_mac_interface_type_t) { self.inner.mark_iface_down(iface); }
            fn change_channel_ex(&mut self, ch: u8, bw: ChannelBandwidth) { self.inner.change_channel_ex(ch, bw); }
            fn set_operating_mode(&mut self, m: OperatingMode) { self.inner.set_operating_mode(m); }
            fn filters_set_scanning(&mut self, s: u8, m: &MacAddr) { self.inner.filters_set_scanning(s, m); }
            fn filters_set_client(&mut self, s: u8, o: &MacAddr, b: &MacAddr) { self.inner.filters_set_client(s, o, b); }
            fn filters_set_ap(&mut self, s: u8, b: &MacAddr) { self.inner.filters_set_ap(s, b); }
            fn filters_set_mesh(&mut self, s: u8, m: &MacAddr) { self.inner.filters_set_mesh(s, m); }
            fn hw_crypto_set_key(&mut self, s: u8, m: &MacAddr, c: KeyCipher, k: &[u8; 16], p: bool) -> bool {
                self.inner.hw_crypto_set_key(s, m, c, k, p)
            }
            fn hw_crypto_clear_key(&mut self, s: u8) { self.inner.hw_crypto_clear_key(s); }
            fn hw_ba_rx_setup(&mut self, p: &MacAddr, t: u8, s: u16, w: u8) -> bool {
                self.inner.hw_ba_rx_setup(p, t, s, w)
            }
            fn hw_ba_rx_setup_vif(&mut self, v: u8, p: &MacAddr, t: u8, s: u16, w: u8) -> bool {
                self.inner.hw_ba_rx_setup_vif(v, p, t, s, w)
            }
            fn hw_ba_rx_teardown(&mut self, p: &MacAddr, t: u8) { self.inner.hw_ba_rx_teardown(p, t); }
            fn get_iface_mac(&self, i: sys::rs_mac_interface_type_t) -> MacAddr { self.inner.get_iface_mac(i) }
            fn post_wifi_event(&mut self, e: i32, d: &[u8]) { self.inner.post_wifi_event(e, d); }
            fn notify_coex_tbtt(&mut self) { self.inner.notify_coex_tbtt(); }
            fn log(&self, l: u8, t: &str, m: &str) { self.inner.log(l, t, m); }
        }

        let m1: MacAddr = [0x02, 0x77, 0x00, 0x00, 0x00, 0x01];
        let ap1: MacAddr = [0x02, 0x77, 0x00, 0x00, 0x00, 0x09];
        let sta_mac: MacAddr = [0x02, 0x88, 0x00, 0x00, 0x00, 0x01];

        let mut cfg = OpenMacConfig::default();
        cfg.mode = OperatingMode::MeshAp;
        cfg.channel = 11;
        cfg.ampdu_enabled = true;
        cfg.mesh_id[..13].copy_from_slice(b"ampdu-ps-mesh");
        cfg.mesh_id_len = 13;
        cfg.mesh_passphrase[..15].copy_from_slice(b"meshpassword123");
        cfg.mesh_passphrase_len = 15;
        cfg.ap_ssid[..11].copy_from_slice(b"AmpduPsTest");
        cfg.ap_ssid_len = 11;
        cfg.ap_auth_mode = AuthMode::Open;

        let mut sta_cfg = OpenMacConfig::default();
        sta_cfg.mode = OperatingMode::Sta;
        sta_cfg.channel = 11;
        sta_cfg.ampdu_enabled = true;
        sta_cfg.sta_ssid[..11].copy_from_slice(b"AmpduPsTest");
        sta_cfg.sta_ssid_len = 11;
        sta_cfg.sta_auth_mode = AuthMode::Open;
        sta_cfg.sta_auto_connect = false;

        let mut io1 = AmpduTrackIo {
            inner: SimIo::new(m1, ap1, 0x9191),
            busy_hw: false,
            ampdu_batch_sizes: std::vec::Vec::new(),
            single_data_count: 0,
        };
        let mut io_sta = SimIo::new(sta_mac, [0x02, 0x88, 0, 0, 0, 2], 0x9292);

        let mut rt1 = std::boxed::Box::new(MacRuntime::empty());
        let mut rt_sta = std::boxed::Box::new(MacRuntime::empty());
        rt1.init(cfg, 1_000, &mut io1);
        rt_sta.init(sta_cfg, 1_000, &mut io_sta);
        rt1.start(1_000, &mut io1);
        rt_sta.start(1_000, &mut io_sta);

        let mut t = 160_000i64;
        rt1.tick(t, &mut io1);
        for tx in io1.inner.tx_queue.drain(..).collect::<std::vec::Vec<_>>() {
            let (f, st) = encode_tx(&tx, &io1.inner);
            rt_sta.on_rx_frame(&f, &rx_meta(11), st, t + 100, &mut io_sta);
        }
        rt_sta.handle_command(
            &MacCommand {
                kind: MacCommandKind::StaConnect,
                mode: OperatingMode::Sta,
                channel: 0,
                bw: ChannelBandwidth::Bw20,
                mac: ZERO_MAC,
                reason_code: 0,
                active_scan: true,
            },
            None,
            t + 500,
            &mut io_sta,
        );
        for _ in 0..16 {
            t += 4_000;
            rt1.tick(t, &mut io1);
            rt_sta.tick(t, &mut io_sta);
            let q1 = io1.inner.tx_queue.drain(..).collect::<std::vec::Vec<_>>();
            let qs = io_sta.tx_queue.drain(..).collect::<std::vec::Vec<_>>();
            for tx in q1 {
                let (f, st) = encode_tx(&tx, &io1.inner);
                rt_sta.on_rx_frame(&f, &rx_meta(11), st, t + 100, &mut io_sta);
            }
            for tx in qs {
                let (f, st) = encode_tx(&tx, &io_sta);
                rt1.on_rx_frame(&f, &rx_meta(11), st, t + 100, &mut io1);
            }
        }
        assert_eq!(rt1.ap().unwrap().authorized_count(), 1);
        assert!(rt1.mesh_ap().unwrap().ap_ba.is_tx_ba_established(&sta_mac, 0));
        io1.inner.tx_queue.clear();
        io1.ampdu_batch_sizes.clear();
        io1.single_data_count = 0;

        let make_ap_eth = |tag: u8| -> [u8; 32] {
            let mut e = [0u8; 32];
            e[0..6].copy_from_slice(&sta_mac);
            e[6..12].copy_from_slice(&ap1);
            e[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
            e[14] = tag;
            e
        };
        let make_qos_null = |pm: bool| -> [u8; 26] {
            let mut f = [0u8; 26];
            f[0] = (crate::frame::FC_TYPE_DATA << 2) | (crate::frame::FC_STYPE_QOS_NULL << 4);
            f[1] = 0x01 | if pm { 0x10 } else { 0x00 };
            f[4..10].copy_from_slice(&ap1);
            f[10..16].copy_from_slice(&sta_mac);
            f[16..22].copy_from_slice(&ap1);
            f
        };

        // Stage an 8-subframe batch in `ap_ampdu_tx` while HW slots are momentarily busy,
        // then transition `sta_mac` to `PM=1` sleep.
        io1.busy_hw = true;
        for tag in 0..8u8 {
            assert!(rt1.on_tx_netif(
                sys::rs_mac_interface_type_t::AP_2_MAC_INTERFACE_TYPE,
                &make_ap_eth(tag),
                t + tag as i64,
                &mut io1,
            ));
        }
        assert_eq!(rt1.mesh_ap().unwrap().ap_ampdu_tx.queued_count(&sta_mac, 0), 8);
        assert_eq!(rt1.tx_sw_q_ap.len(), 0);

        t += 500;
        rt1.on_rx_frame(&make_qos_null(true), &rx_meta(11), RxCryptoStatus::None, t, &mut io1);
        io1.busy_hw = false;

        // Across 110 ms of sleep (> 50 ms & > 1 beacon interval), the 8-subframe batch MUST stay
        // intact in `ap_ampdu_tx` (0 unpacks into `tx_sw_q_ap`, 0 drops), `tx_pending()` MUST
        // stay false, and Beacon TIM IE MUST advertise AID 1!
        let mut saw_tim_aid1 = false;
        for _ in 0..55 {
            t += 2_000;
            rt1.tick(t, &mut io1);
            assert!(!rt1.tx_pending(), "sleeping ap_ampdu_tx batch must not spin tx_pending()");
            for tx in io1.inner.tx_queue.drain(..) {
                if !tx.payload.is_empty() && tx.payload[0] == 0x80 && tx.payload[10..16] == ap1 {
                    let bcn = crate::frame::BeaconFrame::parse_body(&tx.payload[24..]).unwrap();
                    if let Some(tim) = bcn.tim {
                        if tim.aid_is_set(1) {
                            saw_tim_aid1 = true;
                        }
                    }
                }
            }
        }
        assert!(saw_tim_aid1, "Beacon TIM IE must set AID 1 while ap_ampdu_tx holds sleeping batch");
        assert_ne!(rt1.ap().unwrap().external_tim_mask, 0);
        assert_eq!(rt1.mesh_ap().unwrap().ap_ampdu_tx.queued_count(&sta_mac, 0), 8);
        assert_eq!(rt1.mesh_ap().unwrap().ap_ampdu_tx.dropped_batches(), 0);
        assert_eq!(rt1.tx_sw_q_ap.len(), 0);
        assert_eq!(io1.single_data_count, 0);

        // Wake with `PM=0`: batch MUST transmit immediately as a single 8-subframe hardware A-MPDU!
        t += 1_000;
        rt1.on_rx_frame(&make_qos_null(false), &rx_meta(11), RxCryptoStatus::None, t, &mut io1);
        assert_eq!(io1.ampdu_batch_sizes, std::vec![8]);
        assert_eq!(io1.single_data_count, 0);
        assert_eq!(rt1.mesh_ap().unwrap().ap_ampdu_tx.queued_count(&sta_mac, 0), 0);
        assert_eq!(rt1.ap().unwrap().external_tim_mask, 0);

        // Stage another 8-subframe batch while sleeping, then disconnect client -> clean purge!
        io1.busy_hw = true;
        for tag in 10..18u8 {
            assert!(rt1.on_tx_netif(
                sys::rs_mac_interface_type_t::AP_2_MAC_INTERFACE_TYPE,
                &make_ap_eth(tag),
                t + tag as i64,
                &mut io1,
            ));
        }
        t += 500;
        rt1.on_rx_frame(&make_qos_null(true), &rx_meta(11), RxCryptoStatus::None, t, &mut io1);
        io1.busy_hw = false;
        assert_eq!(rt1.mesh_ap().unwrap().ap_ampdu_tx.queued_count(&sta_mac, 0), 8);
        assert_ne!(rt1.ap().unwrap().external_tim_mask, 0);

        rt1.handle_command(
            &MacCommand {
                kind: MacCommandKind::DeauthSta,
                mode: OperatingMode::MeshAp,
                channel: 11,
                bw: ChannelBandwidth::Bw20,
                mac: sta_mac,
                reason_code: 3,
                active_scan: false,
            },
            None,
            t + 500,
            &mut io1,
        );
        assert_eq!(rt1.mesh_ap().unwrap().ap_ampdu_tx.queued_count(&sta_mac, 0), 0);
        assert_eq!(
            rt1.mesh_ap().unwrap().ap_ampdu_tx.free_pool_slots(),
            crate::ampdu::TX_AMPDU_POOL_SIZE
        );
        assert_eq!(rt1.ap().unwrap().external_tim_mask, 0);
    }
}
