//! Pure-Rust BLE 5.0 Peripheral (Slave) Link Layer over ESP32-S3 RW-BLE `CS[2]`.
//!
//! Handles `CONNECT_IND` parsing, 1M PHY anchor timing & resync, CSA#1 channel
//! hopping, LLCP control procedures, 2-slot `TXDESC[2..3]` ping-pong ring, and
//! unified `RXDESC[0..10]` ring draining across ADV (`CS[0]`), Scan (`CS[1]`),
//! and Connection (`CS[2]`).

#[cfg(all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3))]
use core::cell::UnsafeCell;
#[cfg(all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3))]
use core::ptr;
#[cfg(all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3))]
use core::sync::atomic::{fence, AtomicUsize};
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use crate::em::{txdesc_em_offset, ControlStruct, CS_FORMAT_SLAVE_CONN};
use crate::regs::SLOTCLK_MASK;

#[cfg(all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3))]
use openmac_idf_sys::rtos::Spinlock;

#[cfg(all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3))]
use crate::em::{
    pack_data_txph, rxdesc_em_offset, TxDesc, BLE_PTI_CONN, EM_CONN_TXBUF0_OFFSET,
    EM_RXDESC_COUNT,
};
#[cfg(all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3))]
use crate::hw::{
    bd_addr_ref, ble_get_tx_power, ble_read_time, ble_schedule_et, ble_try_read_time, em_pools,
    S_ADV_ACTIVE, S_TX_POWER_DIRTY,
};

pub const TXQ_CAP: usize = 16;
/// Last 4 slots of `TxQueue` are reserved exclusively for LLCP (`LLID = 3`) and ATT responses.
pub const TXQ_RESERVED_SLOTS: usize = 4;
pub const TXQ_NORMAL_LIMIT: usize = TXQ_CAP - TXQ_RESERVED_SLOTS;

pub(crate) static S_CONNECTED: AtomicBool = AtomicBool::new(false);
#[cfg(all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3))]
pub(crate) static S_DISCONNECT_PENDING: AtomicBool = AtomicBool::new(false);
pub(crate) static S_CONN_COUNT: AtomicU32 = AtomicU32::new(0);
pub(crate) static S_CONN_EVENTS: AtomicU32 = AtomicU32::new(0);
pub(crate) static S_CONN_RX_PKTS: AtomicU32 = AtomicU32::new(0);
pub(crate) static S_CONN_TX_PKTS: AtomicU32 = AtomicU32::new(0);
pub(crate) static S_CONN_TX_DROPS: AtomicU32 = AtomicU32::new(0);

pub fn is_connected() -> bool {
    S_CONNECTED.load(Ordering::Acquire)
}

/// Priority lane for outgoing BLE Data Channel PDUs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TxPrio {
    /// Burst/unsolicited traffic (e.g. GATT notifications): capped at `TXQ_NORMAL_LIMIT` (12) slots.
    Notification,
    /// Control traffic (LLCP `LLID = 3` and ATT responses): may use all `TXQ_CAP` (16) slots.
    Control,
}

/// One queued BLE 1M Data Channel TX PDU (max 27 bytes unencrypted).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TxPdu {
    pub llid: u8,
    pub len: u8,
    pub data: [u8; 27],
}

impl TxPdu {
    pub const fn empty() -> Self {
        Self {
            llid: 0,
            len: 0,
            data: [0; 27],
        }
    }
}

/// Fixed-capacity BLE Data Channel TX FIFO with reserved tail slots for LLCP/ATT responses.
pub struct TxQueue {
    buf: [TxPdu; TXQ_CAP],
    head: usize,
    tail: usize,
    count: usize,
}

impl TxQueue {
    pub const fn new() -> Self {
        Self {
            buf: [TxPdu::empty(); TXQ_CAP],
            head: 0,
            tail: 0,
            count: 0,
        }
    }

    pub fn clear(&mut self) {
        self.head = 0;
        self.tail = 0;
        self.count = 0;
    }

    pub fn push_with_prio(&mut self, llid: u8, payload: &[u8], prio: TxPrio) -> bool {
        if payload.len() > 27 {
            return false;
        }
        let limit = match prio {
            TxPrio::Notification => TXQ_NORMAL_LIMIT,
            TxPrio::Control => TXQ_CAP,
        };
        if self.count >= limit {
            return false;
        }
        let slot = &mut self.buf[self.tail];
        slot.llid = llid;
        slot.len = payload.len() as u8;
        slot.data[..payload.len()].copy_from_slice(payload);
        self.tail = (self.tail + 1) % TXQ_CAP;
        self.count += 1;
        true
    }

    pub fn pop(&mut self) -> Option<TxPdu> {
        if self.count == 0 {
            return None;
        }
        let item = self.buf[self.head];
        self.head = (self.head + 1) % TXQ_CAP;
        self.count -= 1;
        Some(item)
    }

    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    pub fn len(&self) -> usize {
        self.count
    }
}

/// Dispatch decision for a received RW-BLE `RXDESC` entry based strictly on `rxlinklbl`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RxDispatchAction {
    Ignore,
    DataRx,
    ConnectInd,
    ScanRx,
}

/// Verify that a `CONNECT_IND` payload's LSB-first on-air `adv_a` matches our
/// local MSB-first eFuse `bd_addr` (i.e. reversed byte order).
#[inline]
pub fn connect_ind_matches_local_addr(adv_a: &[u8; 6], local_bd_addr: &[u8; 6]) -> bool {
    adv_a[0] == local_bd_addr[5]
        && adv_a[1] == local_bd_addr[4]
        && adv_a[2] == local_bd_addr[3]
        && adv_a[3] == local_bd_addr[2]
        && adv_a[4] == local_bd_addr[1]
        && adv_a[5] == local_bd_addr[0]
}

/// Strictly classify a received RW-BLE packet by hardware `rxlinklbl & 0x1f`.
///
/// Prevents passive scan (`linklbl == 1`) from ever hijacking third-party `CONNECT_IND`
/// packets, rejects `CONNECT_IND` whose `AdvA` does not match local `bd_addr`, and prevents
/// ghost connections when advertising is inactive or non-connectable.
pub fn classify_rx_packet(
    linklbl: u8,
    rxstat: u16,
    rxph: u16,
    pdu_len: usize,
    payload: &[u8],
    connected: bool,
    adv_active: bool,
    adv_connectable: bool,
    scan_active: bool,
    local_bd_addr: &[u8; 6],
) -> RxDispatchAction {
    match linklbl & 0x1f {
        2 => {
            if connected {
                RxDispatchAction::DataRx
            } else {
                RxDispatchAction::Ignore
            }
        }
        0 => {
            if !connected
                && adv_active
                && adv_connectable
                && (rxstat & 0x006f) == 0
                && (rxph & 0x000f) == 0x05
                && pdu_len == 34
                && payload.len() >= 34
            {
                if let Some(params) = parse_connect_ind(&payload[..34]) {
                    if connect_ind_matches_local_addr(&params.adv_a, local_bd_addr) {
                        return RxDispatchAction::ConnectInd;
                    }
                }
            }
            RxDispatchAction::Ignore
        }
        1 => {
            if scan_active && (rxstat & 0x006f) == 0 {
                RxDispatchAction::ScanRx
            } else {
                RxDispatchAction::Ignore
            }
        }
        _ => RxDispatchAction::Ignore,
    }
}

/// Parsed fields of a 34-byte BLE `CONNECT_IND` payload (Bluetooth Core Spec Vol 6 Part B §2.3.3.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConnectIndParams {
    pub init_a: [u8; 6],
    pub adv_a: [u8; 6],
    pub aa: u32,
    pub crc_init: u32,
    pub win_size_hs: u16,
    pub win_offset_hs: u16,
    pub interval_hs: u16,
    pub latency: u16,
    pub timeout_hs: u32,
    pub chm: [u8; 5],
    pub hop: u8,
    pub sca: u8,
}

/// Parse and validate a 34-byte `CONNECT_IND` payload.
pub fn parse_connect_ind(buf: &[u8]) -> Option<ConnectIndParams> {
    if buf.len() < 34 {
        return None;
    }
    let mut init_a = [0u8; 6];
    let mut adv_a = [0u8; 6];
    init_a.copy_from_slice(&buf[0..6]);
    adv_a.copy_from_slice(&buf[6..12]);

    let aa = u32::from_le_bytes([buf[12], buf[13], buf[14], buf[15]]);
    let crc_init = u32::from_le_bytes([buf[16], buf[17], buf[18], 0]);
    let win_size = buf[19];
    let win_offset = u16::from_le_bytes([buf[20], buf[21]]);
    let interval = u16::from_le_bytes([buf[22], buf[23]]);
    let latency = u16::from_le_bytes([buf[24], buf[25]]);
    let timeout = u16::from_le_bytes([buf[26], buf[27]]);
    let chm = [buf[28], buf[29], buf[30], buf[31], buf[32]];
    let hop = buf[33] & 0x1f;
    let sca = buf[33] >> 5;

    if aa == 0 || !(6..=3200).contains(&interval) || !(10..=3200).contains(&timeout) {
        return None;
    }
    if !(5..=16).contains(&hop) || (chm[4] & 0xe0) != 0 {
        return None;
    }
    let ch_count: u32 = chm.iter().map(|b| b.count_ones()).sum();
    if ch_count < 2 {
        return None;
    }

    Some(ConnectIndParams {
        init_a,
        adv_a,
        aa,
        crc_init,
        win_size_hs: (win_size as u16) * 4,
        win_offset_hs: win_offset.saturating_mul(4),
        interval_hs: interval * 4,
        latency,
        timeout_hs: (timeout as u32) * 32,
        chm,
        hop,
        sca,
    })
}

/// Convert RW-BLE `RXDESC` sync timestamp (`rxclknsync0`, `rxclknsync1`, `rxfcntsync`)
/// to packet preamble start anchor `(half_slots, half_us_0_to_624)` for 1M PHY.
///
/// Matches `r_lld_core_init` + `r_lld_con_rx_sync_time_update` with calibrated
/// `RADIOTXRXTIM0.RXPATHDLY = 4` (`sync_delay_us = 40 + 4 = 44 us`, `88` half-us).
pub const fn rx_sync_to_anchor(
    rxclknsync0: u16,
    rxclknsync1: u16,
    rxfcntsync: u16,
) -> (u32, u16) {
    let mut hs = (rxclknsync0 as u32) | (((rxclknsync1 & 0x0fff) as u32) << 16);
    let fine = (rxfcntsync & 0x03ff) as i32;
    let mut hus = 624i32 - (2 * 44) - fine;
    while hus < 0 {
        hus += 625;
        hs = hs.wrapping_sub(1) & SLOTCLK_MASK;
    }
    (hs, hus as u16)
}

/// Compute Event 0 nominal transmit-window centre `(center_hs, center_hus)` from
/// `CONNECT_IND` preamble start `(sync_hs, sync_hus)`.
///
/// Matches `r_lld_con_start` with ESP32-S3 ROM `connect_req_dur_tab[0] = 352 us`
/// (`704` half-us full 44-byte `CONNECT_IND` duration on 1M PHY) and
/// `transmitWindowDelay = 1.25 ms` (`4` half-slots). Before programming `ET`,
/// `offset_anchor_minus_hus` subtracts `half_win_hus` so hardware opens RX before
/// `win_offset` and listens across the full `[win_offset, win_offset + win_size]` window.
pub const fn first_conn_anchor(
    sync_hs: u32,
    sync_hus: u16,
    win_offset_hs: u16,
    win_size_hs: u16,
) -> (u32, u16) {
    let mut hs = sync_hs;
    let mut hus = (sync_hus as i32) + 704;
    while hus >= 625 {
        hus -= 625;
        hs = hs.wrapping_add(1) & SLOTCLK_MASK;
    }
    let target_hs = hs
        .wrapping_add(4)
        .wrapping_add(win_offset_hs as u32)
        .wrapping_add((win_size_hs / 2) as u32)
        & SLOTCLK_MASK;
    (target_hs, hus as u16)
}

/// Subtract `sub_hus` half-microseconds (`2 * half_win_us`) from a nominal connection
/// anchor `(anchor_hs, anchor_hus)` to obtain the `ET` opening edge `(et_hs, et_hus)`
/// (matches `r_lld_con_sched_hack`).
pub const fn offset_anchor_minus_hus(
    anchor_hs: u32,
    anchor_hus: u16,
    sub_hus: u32,
) -> (u32, u16) {
    let sub_hs = sub_hus / 625;
    let rem_hus = (sub_hus % 625) as i32;
    let mut hs = anchor_hs.wrapping_sub(sub_hs) & SLOTCLK_MASK;
    let mut hus = (anchor_hus as i32) - rem_hus;
    if hus < 0 {
        hus += 625;
        hs = hs.wrapping_sub(1) & SLOTCLK_MASK;
    }
    (hs, hus as u16)
}

/// Cap slave RX half-window width in microseconds so it never exceeds 8000 us or
/// overlaps adjacent connection events (`half_win_us < (interval_us / 2).saturating_sub(150)`).
pub const fn cap_conn_half_win_us(raw_half_win_us: u32, interval_hs: u16) -> u32 {
    let interval_us = (interval_hs as u32) * 625 / 2;
    let max_for_interval = (interval_us / 2).saturating_sub(151);
    let limit = if max_for_interval < 8000 {
        max_for_interval
    } else {
        8000
    };
    let capped = if raw_half_win_us > limit {
        limit
    } else {
        raw_half_win_us
    };
    if capped < 150 {
        150
    } else {
        capped
    }
}

/// Check whether supervision timeout has elapsed with 28-bit `SLOTCLK` wrap safety.
/// Differences `>= 0x0800_0000` indicate `now_hs` is slightly behind `last_valid_rx_hs`
/// and must not trigger a spurious timeout.
#[inline(always)]
pub const fn supervision_timed_out(now_hs: u32, last_valid_rx_hs: u32, timeout_hs: u32) -> bool {
    let diff = now_hs.wrapping_sub(last_valid_rx_hs) & SLOTCLK_MASK;
    diff < 0x0800_0000 && diff >= timeout_hs
}

/// Encode RW-BLE `CS.rxwincntl` from half-window width `half_win_us` (so total hardware
/// listening window from `ET` start is `2 * half_win_us` microseconds; matches
/// `r_lld_con_evt_start_cbk`).
#[inline(always)]
pub const fn pack_rxwincntl_us(half_win_us: u32) -> u16 {
    if half_win_us <= 8191 {
        half_win_us as u16
    } else {
        let total_us = half_win_us * 2;
        0x8000 | (((total_us + 624) / 625) as u16)
    }
}

/// Check whether `(target_hs, target_hus)` is at least `lead_hus` half-microseconds
/// ahead of `(now_hs, now_hus)` modulo the 28-bit `SLOTCLK` counter (hardware requires
/// `>= 350` half-us prefetch lead in `r_sch_prog_ble_push_hack`).
pub const fn time_is_at_least_future(
    now_hs: u32,
    now_hus: u16,
    target_hs: u32,
    target_hus: u16,
    lead_hus: u32,
) -> bool {
    let mut min_hs = now_hs.wrapping_add(lead_hus / 625) & SLOTCLK_MASK;
    let mut min_hus = (now_hus as u32) + (lead_hus % 625);
    if min_hus >= 625 {
        min_hus -= 625;
        min_hs = min_hs.wrapping_add(1) & SLOTCLK_MASK;
    }
    let diff_hs = target_hs.wrapping_sub(min_hs) & SLOTCLK_MASK;
    if diff_hs >= 0x0800_0000 {
        false
    } else if diff_hs > 0 {
        true
    } else {
        (target_hus as u32) >= min_hus
    }
}

/// Advance CSA#1 unmapped channel index (`(last + hop * evt_inc) mod 37`).
#[inline(always)]
pub const fn csa1_next_unmapped(last_unmapped: u8, hop: u8, evt_inc: u16) -> u8 {
    (((last_unmapped as u32) + (hop as u32) * (evt_inc as u32)) % 37) as u8
}

/// Populate `CS[2]` for a BLE 1M Slave connection (`CS_FORMAT_SLAVE_CONN = 0x03`).
pub fn configure_slave_conn_cs(
    cs: &mut ControlStruct,
    params: &ConnectIndParams,
    initial_unmapped_ch: u8,
    rxwin_cntl: u16,
) {
    cs.clear();
    cs.set_cntl(CS_FORMAT_SLAVE_CONN | (1 << 10)); // 0x0403
    cs.set_conn_linkcntl(2); // 0x0802
    cs.set_thrcntl_ratecntl(0x1100); // RXTHR=1, TXTHR=1, 1M PHY
    cs.set_syncword(params.aa);
    cs.set_crcinit(params.crc_init);
    cs.set_hopcntl(0x8000 | ((params.hop as u16) << 8) | ((initial_unmapped_ch as u16) & 0x3f));
    cs.set_txrxcntl(crate::hw::ble_get_tx_power() as u16);
    cs.set_rxwincntl(rxwin_cntl);
    cs.set_txdescptr(txdesc_em_offset(2));
    cs.set_chmap(&params.chm);
    cs.set_maxrxbyte(64);
    cs.set_conn_maxrxtime(0);
    cs.set_evtcnt(0);
}

/// Result of processing a received LLCP Control PDU (`LLID = 3`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LlcpAction {
    None,
    Reply(usize),
    Terminate,
    ScheduleChMapUpdate {
        chm: [u8; 5],
        instant: u16,
    },
    ScheduleConnUpdate {
        win_size_hs: u16,
        win_offset_hs: u16,
        interval_hs: u16,
        latency: u16,
        timeout_hs: u32,
        instant: u16,
    },
}

/// Handle a BLE 5.0 LLCP Control PDU (`LLID = 3`).
pub fn handle_llcp_pdu(pdu: &[u8], version_sent: &mut bool, out_rsp: &mut [u8; 27]) -> LlcpAction {
    if pdu.is_empty() {
        return LlcpAction::None;
    }
    let op = pdu[0];
    match op {
        // LL_CONNECTION_UPDATE_IND (12 bytes)
        0x00 => {
            if pdu.len() < 12 {
                return LlcpAction::None;
            }
            let win_size_hs = (pdu[1] as u16) * 4;
            let win_offset_hs = u16::from_le_bytes([pdu[2], pdu[3]]).saturating_mul(4);
            let interval = u16::from_le_bytes([pdu[4], pdu[5]]);
            let latency = u16::from_le_bytes([pdu[6], pdu[7]]);
            let timeout = u16::from_le_bytes([pdu[8], pdu[9]]);
            let instant = u16::from_le_bytes([pdu[10], pdu[11]]);

            if !(6..=3200).contains(&interval) || !(10..=3200).contains(&timeout) {
                return LlcpAction::None;
            }
            let interval_hs = interval * 4;
            if interval_hs < 24 {
                return LlcpAction::None;
            }
            let timeout_hs = (timeout as u32) * 32;

            LlcpAction::ScheduleConnUpdate {
                win_size_hs,
                win_offset_hs,
                interval_hs,
                latency,
                timeout_hs,
                instant,
            }
        }
        // LL_CHANNEL_MAP_IND (8 bytes)
        0x01 => {
            if pdu.len() < 8 {
                return LlcpAction::None;
            }
            let chm = [pdu[1], pdu[2], pdu[3], pdu[4], pdu[5] & 0x1f];
            let active_ch: u32 = chm.iter().map(|b| b.count_ones()).sum();
            if active_ch < 2 {
                return LlcpAction::None;
            }
            let instant = u16::from_le_bytes([pdu[6], pdu[7]]);
            LlcpAction::ScheduleChMapUpdate { chm, instant }
        }
        // LL_TERMINATE_IND
        0x02 => LlcpAction::Terminate,
        // LL_FEATURE_REQ -> LL_FEATURE_RSP (basic 1M unencrypted BLE)
        0x08 => {
            out_rsp[0] = 0x09;
            out_rsp[1..9].fill(0);
            LlcpAction::Reply(9)
        }
        // LL_VERSION_IND -> reply once with BLE 5.0 (vers=0x09)
        0x0c => {
            if *version_sent {
                LlcpAction::None
            } else {
                *version_sent = true;
                out_rsp[0..6].copy_from_slice(&[0x0c, 0x09, 0xff, 0xff, 0x01, 0x00]);
                LlcpAction::Reply(6)
            }
        }
        // LL_PING_REQ -> LL_PING_RSP
        0x12 => {
            out_rsp[0] = 0x13;
            LlcpAction::Reply(1)
        }
        // LL_LENGTH_REQ -> LL_LENGTH_RSP (27 B / 328 us)
        0x14 => {
            out_rsp[0..9].copy_from_slice(&[0x15, 27, 0, 0x48, 0x01, 27, 0, 0x48, 0x01]);
            LlcpAction::Reply(9)
        }
        // Unknown / unsupported LLCP opcode -> LL_UNKNOWN_RSP
        _ => {
            out_rsp[0] = 0x07;
            out_rsp[1] = op;
            LlcpAction::Reply(2)
        }
    }
}

#[cfg(all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3))]
mod hw_conn {
    use super::*;

    struct SyncCell<T>(UnsafeCell<T>);
    unsafe impl<T> Sync for SyncCell<T> {}

    static S_TXQ_LOCK: Spinlock = Spinlock::new();
    static S_TXQ: SyncCell<TxQueue> = SyncCell(UnsafeCell::new(TxQueue::new()));

    struct PendingChMap {
        active: bool,
        chm: [u8; 5],
        instant: u16,
    }

    struct PendingConnUpd {
        active: bool,
        win_size_hs: u16,
        win_offset_hs: u16,
        interval_hs: u16,
        latency: u16,
        timeout_hs: u32,
        instant: u16,
    }

    struct ConnState {
        params: ConnectIndParams,
        anchor_hs: u32,
        anchor_hus: u16,
        synced: bool,
        event_rx_synced: bool,
        intervals_since_sync: u32,
        last_valid_rx_hs: u32,
        conn_evt_cnt: u16,
        unmapped_ch: u8,
        sched_et_idx: usize,
        tx_prod: usize,
        version_sent: bool,
        terminate_rx: bool,
        disconnect_evts: u8,
        pending_chm: PendingChMap,
        pending_upd: PendingConnUpd,
    }

    impl ConnState {
        const fn new() -> Self {
            Self {
                params: ConnectIndParams {
                    init_a: [0; 6],
                    adv_a: [0; 6],
                    aa: 0,
                    crc_init: 0,
                    win_size_hs: 0,
                    win_offset_hs: 0,
                    interval_hs: 40,
                    latency: 0,
                    timeout_hs: 3200,
                    chm: [0xff, 0xff, 0xff, 0xff, 0x1f],
                    hop: 7,
                    sca: 0,
                },
                anchor_hs: 0,
                anchor_hus: 0,
                synced: false,
                event_rx_synced: false,
                intervals_since_sync: 0,
                last_valid_rx_hs: 0,
                conn_evt_cnt: 0,
                unmapped_ch: 0,
                sched_et_idx: 0,
                tx_prod: 0,
                version_sent: false,
                terminate_rx: false,
                disconnect_evts: 0,
                pending_chm: PendingChMap {
                    active: false,
                    chm: [0; 5],
                    instant: 0,
                },
                pending_upd: PendingConnUpd {
                    active: false,
                    win_size_hs: 0,
                    win_offset_hs: 0,
                    interval_hs: 0,
                    latency: 0,
                    timeout_hs: 0,
                    instant: 0,
                },
            }
        }
    }

    static S_CONN: SyncCell<ConnState> = SyncCell(UnsafeCell::new(ConnState::new()));
    static S_RX_CUR: AtomicUsize = AtomicUsize::new(0);

    pub(crate) fn reset_rx_ring_cursor() {
        S_RX_CUR.store(0, Ordering::Release);
    }

    pub(crate) fn enqueue_tx(llid: u8, payload: &[u8], prio: TxPrio) -> bool {
        if !is_connected() {
            return false;
        }
        S_TXQ_LOCK.enter();
        let ok = unsafe { (*S_TXQ.0.get()).push_with_prio(llid, payload, prio) };
        S_TXQ_LOCK.exit();
        if !ok {
            S_CONN_TX_DROPS.fetch_add(1, Ordering::Relaxed);
        }
        ok
    }

    /// Request a graceful BLE disconnect from any core (Core 1 safe).
    /// Enqueues `LL_TERMINATE_IND` (0x13 = Remote User Terminated Connection) and marks
    /// pending disconnect so `ble_sched_task` on Core 0 transmits it and tears down cleanly.
    pub(crate) fn request_disconnect() {
        if !is_connected() {
            S_DISCONNECT_PENDING.store(false, Ordering::Release);
            return;
        }
        if !S_DISCONNECT_PENDING.swap(true, Ordering::AcqRel) {
            let _ = enqueue_tx(3, &[0x02, 0x13], TxPrio::Control);
        }
        crate::hw::ble_notify_sched_task();
    }

    /// Tear down the active connection cleanly on Core 0 (after current ET finished or on FSM recovery).
    pub(crate) unsafe fn teardown_connection() {
        S_CONNECTED.store(false, Ordering::Release);
        S_DISCONNECT_PENDING.store(false, Ordering::Release);

        let pools = em_pools();
        if pools.is_allocated() {
            // Mark TXDESC[2..3] TXDONE=1 so stale PDUs can never leak across reconnections.
            ptr::write_volatile(
                &mut (*pools.txdesc_mut(2)).txptr,
                0x8000 | txdesc_em_offset(3),
            );
            ptr::write_volatile(
                &mut (*pools.txdesc_mut(3)).txptr,
                0x8000 | txdesc_em_offset(2),
            );
        }

        S_TXQ_LOCK.enter();
        (*S_TXQ.0.get()).clear();
        S_TXQ_LOCK.exit();
        crate::gatt::gatt_reset_connection();
    }

    unsafe fn tx_ring_idle(pools: &crate::em::EmPools) -> bool {
        let p2 = ptr::read_volatile(&(*pools.txdesc_mut(2)).txptr);
        let p3 = ptr::read_volatile(&(*pools.txdesc_mut(3)).txptr);
        if (p2 & 0x8000) == 0 || (p3 & 0x8000) == 0 {
            return false;
        }
        S_TXQ_LOCK.enter();
        let empty = (*S_TXQ.0.get()).is_empty();
        S_TXQ_LOCK.exit();
        empty
    }

    unsafe fn pump_tx(st: &mut ConnState) {
        let pools = em_pools();
        if !pools.is_allocated() {
            return;
        }
        for _ in 0..2 {
            let slot = st.tx_prod & 1;
            let tx = pools.txdesc_mut(2 + slot);
            let cur_ptr = ptr::read_volatile(&(*tx).txptr);
            if (cur_ptr & 0x8000) == 0 {
                // Hardware still owns this TXDESC slot
                break;
            }
            fence(Ordering::Acquire);

            S_TXQ_LOCK.enter();
            let q = &mut *S_TXQ.0.get();
            let item = q.pop();
            let more_data = !q.is_empty();
            S_TXQ_LOCK.exit();

            let Some(pdu) = item else {
                break;
            };

            let len = pdu.len as usize;
            let buf_base = pools.scan_rsp_buf.add(0x40 + slot * 0x40);
            for i in 0..len {
                ptr::write_volatile(buf_base.add(i), pdu.data[i]);
            }
            ptr::write_volatile(
                &mut (*tx).txdataptr,
                EM_CONN_TXBUF0_OFFSET + (slot as u16) * 0x40,
            );
            ptr::write_volatile(
                &mut (*tx).txphadv,
                pack_data_txph(pdu.llid, more_data, pdu.len),
            );
            fence(Ordering::Release);
            let next_desc = txdesc_em_offset(2 + (slot ^ 1));
            ptr::write_volatile(&mut (*tx).txptr, next_desc);

            st.tx_prod ^= 1;
            S_CONN_TX_PKTS.fetch_add(1, Ordering::Relaxed);
        }
    }

    unsafe fn on_connect_ind(
        buf: &[u8],
        rxclknsync0: u16,
        rxclknsync1: u16,
        rxfcntsync: u16,
    ) {
        let Some(params) = parse_connect_ind(buf) else {
            return;
        };
        if !connect_ind_matches_local_addr(&params.adv_a, bd_addr_ref()) {
            return;
        }
        let pools = em_pools();
        if !pools.is_allocated() {
            return;
        }

        let (sync_hs, sync_hus) = rx_sync_to_anchor(rxclknsync0, rxclknsync1, rxfcntsync);
        let (mut anchor_hs, first_hus) =
            first_conn_anchor(sync_hs, sync_hus, params.win_offset_hs, params.win_size_hs);
        let mut evt_cnt: u16 = 0;
        // RW-BLE CS.hopcntl stores lastUnmappedChannel; hardware adds `hop` mod 37 at event start.
        let mut unmapped = 0u8;
        let half_win_us = cap_conn_half_win_us(
            (params.win_size_hs as u32) * 625 / 4 + 150,
            params.interval_hs,
        );
        let (mut et_hs, mut et_hus) =
            offset_anchor_minus_hus(anchor_hs, first_hus, half_win_us * 2);

        let Some((now_hs, now_hus)) = ble_try_read_time() else {
            return;
        };
        while !time_is_at_least_future(now_hs, now_hus, et_hs, et_hus, 450) && evt_cnt < 6 {
            evt_cnt = evt_cnt.wrapping_add(1);
            anchor_hs = anchor_hs.wrapping_add(params.interval_hs as u32) & SLOTCLK_MASK;
            unmapped = csa1_next_unmapped(unmapped, params.hop, 1);
            let (nh, nhu) = offset_anchor_minus_hus(anchor_hs, first_hus, half_win_us * 2);
            et_hs = nh;
            et_hus = nhu;
        }
        let rxwin = pack_rxwincntl_us(half_win_us);

        // Initialise 2-slot circular Data Channel TXDESC[2..3] ring with TXDONE=1
        ptr::write_volatile(
            pools.txdesc_mut(2),
            TxDesc {
                txptr: 0x8000 | txdesc_em_offset(3),
                txphadv: 0,
                txdataptr: 0,
                aux0: 0,
                aux1: 0,
                aux2: 0,
                aux3: 0,
            },
        );
        ptr::write_volatile(
            pools.txdesc_mut(3),
            TxDesc {
                txptr: 0x8000 | txdesc_em_offset(2),
                txphadv: 0,
                txdataptr: 0,
                aux0: 0,
                aux1: 0,
                aux2: 0,
                aux3: 0,
            },
        );

        configure_slave_conn_cs(&mut *pools.cs_mut(2), &params, unmapped, rxwin);
        (*pools.cs_mut(2)).set_evtcnt(evt_cnt);

        S_TXQ_LOCK.enter();
        (*S_TXQ.0.get()).clear();
        S_TXQ_LOCK.exit();
        crate::gatt::gatt_reset_connection();

        let et_idx = crate::adv::next_et_idx();
        let dur_hs = ((half_win_us * 2) / 312 + 8).max(16) as u16;

        let st = &mut *S_CONN.0.get();
        st.params = params;
        st.anchor_hs = anchor_hs;
        st.anchor_hus = first_hus;
        st.synced = false;
        st.event_rx_synced = false;
        st.intervals_since_sync = 0;
        st.last_valid_rx_hs = now_hs;
        st.conn_evt_cnt = evt_cnt;
        st.unmapped_ch = unmapped;
        st.sched_et_idx = et_idx;
        st.tx_prod = 0;
        st.version_sent = false;
        st.terminate_rx = false;
        st.disconnect_evts = 0;
        st.pending_chm.active = false;
        st.pending_upd.active = false;

        S_DISCONNECT_PENDING.store(false, Ordering::Release);
        S_CONN_COUNT.fetch_add(1, Ordering::Relaxed);
        S_CONNECTED.store(true, Ordering::Release);

        ble_schedule_et(et_idx, 2, et_hs, et_hus, dur_hs, BLE_PTI_CONN);
        S_CONN_EVENTS.fetch_add(1, Ordering::Relaxed);
    }

    unsafe fn on_data_rx(
        rxstat: u16,
        rxphce: u16,
        rxclknsync0: u16,
        rxclknsync1: u16,
        rxfcntsync: u16,
        payload: &[u8],
    ) {
        let st = &mut *S_CONN.0.get();

        // Latch slave anchor from the first packet with valid sync + CRC in this event
        if (rxstat & 0x0009) == 0 && !st.event_rx_synced {
            let (hs, hus) = rx_sync_to_anchor(rxclknsync0, rxclknsync1, rxfcntsync);
            st.anchor_hs = hs;
            st.anchor_hus = hus;
            st.synced = true;
            st.event_rx_synced = true;
            st.intervals_since_sync = 0;
        }

        // Reject packets with SYNC/RXTIME/LEN/CRC/MIC errors
        if (rxstat & 0x006f) != 0 {
            return;
        }

        let (now_hs, _) = ble_read_time();
        st.last_valid_rx_hs = now_hs;

        // Ignore retransmitted duplicates (NESNERR = bit 4)
        if (rxstat & 0x0010) != 0 {
            return;
        }

        S_CONN_RX_PKTS.fetch_add(1, Ordering::Relaxed);

        let llid = (rxphce & 0x0003) as u8;
        let len = ((rxphce >> 8) & 0x00ff) as usize;
        if len == 0 || len > payload.len() {
            return;
        }

        if llid == 3 {
            let mut rsp = [0u8; 27];
            match handle_llcp_pdu(&payload[..len], &mut st.version_sent, &mut rsp) {
                LlcpAction::None => {}
                LlcpAction::Reply(n) => {
                    let _ = enqueue_tx(3, &rsp[..n], TxPrio::Control);
                }
                LlcpAction::Terminate => {
                    st.terminate_rx = true;
                }
                LlcpAction::ScheduleChMapUpdate { chm, instant } => {
                    st.pending_chm = PendingChMap {
                        active: true,
                        chm,
                        instant,
                    };
                }
                LlcpAction::ScheduleConnUpdate {
                    win_size_hs,
                    win_offset_hs,
                    interval_hs,
                    latency,
                    timeout_hs,
                    instant,
                } => {
                    st.pending_upd = PendingConnUpd {
                        active: true,
                        win_size_hs,
                        win_offset_hs,
                        interval_hs,
                        latency,
                        timeout_hs,
                        instant,
                    };
                }
            }
        } else if llid == 1 || llid == 2 {
            let mut rsp = [0u8; 27];
            let mut ntf = [0u8; 27];
            let (rsp_len, ntf_len) =
                crate::gatt::gatt_handle_acl_rx(llid, &payload[..len], &mut rsp, &mut ntf);
            if rsp_len > 0 && enqueue_tx(2, &rsp[..rsp_len], TxPrio::Control) {
                crate::gatt::S_GATT_TX.fetch_add(1, Ordering::Relaxed);
            }
            if ntf_len > 0 && enqueue_tx(2, &ntf[..ntf_len], TxPrio::Notification) {
                crate::gatt::S_GATT_TX.fetch_add(1, Ordering::Relaxed);
            }
        }

        pump_tx(st);
    }

    pub(crate) unsafe fn conn_tick() {
        if !is_connected() {
            return;
        }
        let pools = em_pools();
        if !pools.is_allocated() {
            return;
        }
        let st = &mut *S_CONN.0.get();
        pump_tx(st);

        // Check exact ET status for our scheduled CS[2] event (status >= 3 means completed/skipped)
        let extab0 = ptr::read_volatile(&(*pools.et_mut(st.sched_et_idx)).extab0);
        let status = (extab0 >> 3) & 0x07;
        if status < 3 {
            return;
        }

        if st.terminate_rx {
            teardown_connection();
            return;
        }

        if S_DISCONNECT_PENDING.load(Ordering::Acquire) {
            st.disconnect_evts = st.disconnect_evts.saturating_add(1);
            // Tear down once LL_TERMINATE_IND has drained from TXDESC[2..3] or after 3 events.
            if (st.disconnect_evts >= 2 && tx_ring_idle(pools)) || st.disconnect_evts >= 3 {
                teardown_connection();
                return;
            }
        }

        let Some((now_hs, now_hus)) = ble_try_read_time() else {
            return;
        };
        if supervision_timed_out(now_hs, st.last_valid_rx_hs, st.params.timeout_hs) {
            teardown_connection();
            return;
        }

        // Compute next event anchor + shifted ET start strictly >= 450 hus in the future
        let mut evt_inc: u16 = 0;
        let mut intervals_from_anchor = st.intervals_since_sync;
        let mut next_hs: u32;
        let mut half_win_us: u32;
        let mut et_hs: u32;
        let mut et_hus: u16;
        let intv = (st.params.interval_hs as u32).max(24);

        loop {
            evt_inc = evt_inc.wrapping_add(1);
            intervals_from_anchor = intervals_from_anchor.wrapping_add(1);
            next_hs = st
                .anchor_hs
                .wrapping_add(intervals_from_anchor.wrapping_mul(intv))
                & SLOTCLK_MASK;
            let drift_us = intervals_from_anchor
                .saturating_mul(intv)
                .saturating_mul(313)
                / 1000;
            let raw_half_win = if !st.synced {
                (st.params.win_size_hs as u32) * 625 / 4 + 150 + drift_us
            } else {
                200u32 + drift_us
            };
            half_win_us = cap_conn_half_win_us(raw_half_win, st.params.interval_hs);
            let (eh, ehu) = offset_anchor_minus_hus(next_hs, st.anchor_hus, half_win_us * 2);
            et_hs = eh;
            et_hus = ehu;
            if time_is_at_least_future(now_hs, now_hus, et_hs, et_hus, 450) {
                break;
            }
            if evt_inc >= 64 {
                teardown_connection();
                return;
            }
        }

        st.intervals_since_sync = intervals_from_anchor;
        st.conn_evt_cnt = st.conn_evt_cnt.wrapping_add(evt_inc);
        st.unmapped_ch = csa1_next_unmapped(st.unmapped_ch, st.params.hop, evt_inc);

        let cs = &mut *pools.cs_mut(2);

        if S_TX_POWER_DIRTY.swap(false, Ordering::AcqRel) {
            cs.set_txrxcntl(ble_get_tx_power() as u16);
        }

        if st.pending_chm.active {
            let diff = st.conn_evt_cnt.wrapping_sub(st.pending_chm.instant);
            if diff < 0x8000 {
                st.params.chm = st.pending_chm.chm;
                cs.set_chmap(&st.params.chm);
                st.pending_chm.active = false;
            }
        }

        if st.pending_upd.active {
            let diff = st.conn_evt_cnt.wrapping_sub(st.pending_upd.instant);
            if diff < 0x8000 {
                let anchor_at_inst = next_hs
                    .wrapping_sub((diff as u32).wrapping_mul(intv))
                    & SLOTCLK_MASK;
                st.params.win_size_hs = st.pending_upd.win_size_hs;
                st.params.interval_hs = st.pending_upd.interval_hs.max(24);
                st.params.latency = st.pending_upd.latency;
                st.params.timeout_hs = st.pending_upd.timeout_hs.max(320);
                let new_intv = st.params.interval_hs as u32;
                next_hs = anchor_at_inst
                    .wrapping_add(st.pending_upd.win_offset_hs as u32)
                    .wrapping_add((st.pending_upd.win_size_hs / 2) as u32)
                    .wrapping_add((diff as u32).wrapping_mul(new_intv))
                    & SLOTCLK_MASK;
                st.anchor_hs = next_hs;
                st.intervals_since_sync = 0;
                st.synced = false;
                st.pending_upd.active = false;

                half_win_us = cap_conn_half_win_us(
                    (st.params.win_size_hs as u32) * 625 / 4 + 150,
                    st.params.interval_hs,
                );
                let (eh, ehu) = offset_anchor_minus_hus(next_hs, st.anchor_hus, half_win_us * 2);
                et_hs = eh;
                et_hus = ehu;
                let mut guard = 0u8;
                while !time_is_at_least_future(now_hs, now_hus, et_hs, et_hus, 450) && guard < 16 {
                    guard += 1;
                    st.intervals_since_sync += 1;
                    st.conn_evt_cnt = st.conn_evt_cnt.wrapping_add(1);
                    st.unmapped_ch = csa1_next_unmapped(st.unmapped_ch, st.params.hop, 1);
                    next_hs = next_hs.wrapping_add(new_intv) & SLOTCLK_MASK;
                    let (neh, nehu) =
                        offset_anchor_minus_hus(next_hs, st.anchor_hus, half_win_us * 2);
                    et_hs = neh;
                    et_hus = nehu;
                }
            }
        }

        let rxwin_cntl = pack_rxwincntl_us(half_win_us);

        // Update only HOPCNTL, RXWINCNTL, and EVTCNT — never overwrite LINKCNTL (SN/NESN) or TXDESCPTR
        cs.set_hopcntl(
            0x8000 | ((st.params.hop as u16) << 8) | ((st.unmapped_ch as u16) & 0x3f),
        );
        cs.set_rxwincntl(rxwin_cntl);
        cs.set_evtcnt(st.conn_evt_cnt);

        st.event_rx_synced = false;
        pump_tx(st);

        let next_et = crate::adv::next_et_idx();
        st.sched_et_idx = next_et;
        let dur_hs = ((half_win_us * 2) / 312 + 8).max(16) as u16;
        ble_schedule_et(next_et, 2, et_hs, et_hus, dur_hs, BLE_PTI_CONN);
        S_CONN_EVENTS.fetch_add(1, Ordering::Relaxed);
    }

    /// Unified `RXDESC[0..10]` ring drain shared by ADV (`CS[0]`), Scan (`CS[1]`),
    /// and Connection (`CS[2]`). Strictly dispatches by hardware `rxlinklbl & 0x1f`
    /// with Acquire/Release DMA fences and recycles each descriptor before callbacks.
    pub(crate) unsafe fn ble_drain_rx() {
        let pools = em_pools();
        if !pools.is_allocated() {
            return;
        }

        let mut cur = S_RX_CUR.load(Ordering::Relaxed) % EM_RXDESC_COUNT;
        for _ in 0..EM_RXDESC_COUNT {
            let rx = pools.rxdesc_mut(cur);
            let rxptr = ptr::read_volatile(&(*rx).rxptr);
            if (rxptr & 0x8000) == 0 {
                break;
            }
            fence(Ordering::Acquire);

            let rxstat = ptr::read_volatile(&(*rx).rxstat);
            let rxph = ptr::read_volatile(&(*rx).rxphadv);
            let rxchass = ptr::read_volatile(&(*rx).rxchass);
            let rxclknsync0 = ptr::read_volatile(&(*rx).rxclknsync0);
            let rxclknsync1 = ptr::read_volatile(&(*rx).rxclknsync1);
            let rxfcntsync = ptr::read_volatile(&(*rx).rxfcntsync);
            let linklbl = (ptr::read_volatile(&(*rx).rxlinklbl) & 0x1f) as u8;

            let pdu_len = ((rxph >> 8) & 0x00ff) as usize;
            let mut raw = [0u8; 64];
            let copy_len = pdu_len.min(raw.len());
            let buf_ptr = pools.rx_bufs[cur];
            for i in 0..copy_len {
                raw[i] = ptr::read_volatile(buf_ptr.add(i));
            }

            // Hand RXDESC[cur] back to hardware immediately before running callbacks
            let next_idx = (cur + 1) % EM_RXDESC_COUNT;
            fence(Ordering::Release);
            ptr::write_volatile(&mut (*rx).rxstat, 0);
            ptr::write_volatile(&mut (*rx).rxptr, rxdesc_em_offset(next_idx));
            cur = next_idx;
            S_RX_CUR.store(cur, Ordering::Relaxed);

            let action = classify_rx_packet(
                linklbl,
                rxstat,
                rxph,
                pdu_len,
                &raw[..copy_len],
                is_connected(),
                S_ADV_ACTIVE.load(Ordering::Acquire),
                crate::adv::S_ADV_CONNECTABLE.load(Ordering::Acquire),
                crate::scan::S_SCAN_ACTIVE.load(Ordering::Acquire),
                bd_addr_ref(),
            );

            match action {
                RxDispatchAction::DataRx => {
                    on_data_rx(
                        rxstat,
                        rxph,
                        rxclknsync0,
                        rxclknsync1,
                        rxfcntsync,
                        &raw[..copy_len],
                    );
                }
                RxDispatchAction::ConnectInd => {
                    on_connect_ind(&raw[..34], rxclknsync0, rxclknsync1, rxfcntsync);
                }
                RxDispatchAction::ScanRx => {
                    crate::scan::ingest_scan_rx(rxph, rxchass, &raw[..copy_len]);
                }
                RxDispatchAction::Ignore => {}
            }
        }
    }
}

pub(crate) fn conn_enqueue_notify(l2cap_frame: &[u8]) -> bool {
    #[cfg(all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3))]
    {
        hw_conn::enqueue_tx(2, l2cap_frame, TxPrio::Notification)
    }
    #[cfg(not(all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3)))]
    {
        let _ = l2cap_frame;
        false
    }
}

pub(crate) fn conn_request_disconnect() {
    #[cfg(all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3))]
    {
        hw_conn::request_disconnect();
    }
    #[cfg(not(all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3)))]
    {
        S_CONNECTED.store(false, Ordering::Release);
    }
}

#[cfg(all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3))]
pub(crate) unsafe fn conn_force_teardown_on_error() {
    hw_conn::teardown_connection();
}

#[cfg(all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3))]
pub(crate) fn reset_rx_ring_cursor() {
    hw_conn::reset_rx_ring_cursor();
}

#[cfg(all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3))]
pub(crate) unsafe fn conn_tick() {
    hw_conn::conn_tick();
}

#[cfg(all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3))]
pub(crate) unsafe fn ble_drain_rx() {
    hw_conn::ble_drain_rx();
}
