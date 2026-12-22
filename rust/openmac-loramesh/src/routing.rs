//! Multi-hop flood/direct routing, duplicate suppression, LRU route cache and duty budget.

use crate::packet::{MeshPacket, PayloadType, MAX_PATH_HOPS};
#[cfg(test)]
use crate::packet::RouteType;
use crate::MeshError;

/// FNV-1a 64-bit digest over immutable fields only (`payload_type`, `version`, `payload`).
/// Excludes mutable `route_type`, `transport_codes`, `path_len` and `path`.
pub fn packet_digest(pkt: &MeshPacket) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in [pkt.payload_type as u8, pkt.version]
        .iter()
        .chain(pkt.payload())
    {
        h ^= u64::from(*b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

#[derive(Debug, Clone, Copy, Default)]
struct DupEntry {
    digest: u64,
    seen_ms: u32,
    active: bool,
}

/// Fixed-size duplicate suppression table with `u32` wrap-safe TTL expiry.
#[derive(Debug, Clone)]
pub struct DuplicateTable<const N: usize = 64> {
    ttl_ms: u32,
    entries: [DupEntry; N],
    cursor: usize,
}

impl<const N: usize> DuplicateTable<N> {
    /// Creates a table expiring entries after `ttl_ms` milliseconds.
    pub const fn new(ttl_ms: u32) -> Self {
        Self {
            ttl_ms,
            entries: [DupEntry {
                digest: 0,
                seen_ms: 0,
                active: false,
            }; N],
            cursor: 0,
        }
    }

    /// Returns `true` if `pkt` was already seen inside `ttl_ms`, otherwise records it.
    pub fn check_and_insert(&mut self, now_ms: u32, pkt: &MeshPacket) -> bool {
        let d = packet_digest(pkt);
        let mut free: Option<usize> = None;
        for (i, e) in self.entries.iter_mut().enumerate() {
            if e.active && now_ms.wrapping_sub(e.seen_ms) >= self.ttl_ms {
                e.active = false;
            }
            if e.active {
                if e.digest == d {
                    return true;
                }
            } else if free.is_none() {
                free = Some(i);
            }
        }
        let idx = free.unwrap_or_else(|| {
            let c = self.cursor % N;
            self.cursor = (self.cursor + 1) % N;
            c
        });
        self.entries[idx] = DupEntry {
            digest: d,
            seen_ms: now_ms,
            active: true,
        };
        false
    }
}

/// One learned reverse path to a peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RouteEntry {
    /// 1-byte peer hash.
    pub peer_hash: u8,
    /// Reversed hop hashes from this node towards the peer.
    pub path: [u8; MAX_PATH_HOPS],
    /// Number of valid hops in `path`.
    pub path_len: u8,
    /// Observed SNR in quarter-dB steps.
    pub snr_q2: i8,
    /// Timestamp when last refreshed or used.
    pub updated_ms: u32,
    valid: bool,
}

impl Default for RouteEntry {
    fn default() -> Self {
        Self {
            peer_hash: 0,
            path: [0; MAX_PATH_HOPS],
            path_len: 0,
            snr_q2: 0,
            updated_ms: 0,
            valid: false,
        }
    }
}

impl RouteEntry {
    /// Active reversed path slice.
    pub fn path(&self) -> &[u8] {
        &self.path[..usize::from(self.path_len)]
    }
}

/// Fixed-size LRU cache of learned peer paths.
#[derive(Debug, Clone)]
pub struct RouteCache<const N: usize = 32> {
    entries: [RouteEntry; N],
    ticks: u32,
    order: [u32; N],
}

impl<const N: usize> Default for RouteCache<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> RouteCache<N> {
    /// Creates an empty route cache.
    pub const fn new() -> Self {
        Self {
            entries: [RouteEntry {
                peer_hash: 0,
                path: [0; MAX_PATH_HOPS],
                path_len: 0,
                snr_q2: 0,
                updated_ms: 0,
                valid: false,
            }; N],
            ticks: 0,
            order: [0; N],
        }
    }

    fn touch(&mut self, idx: usize) {
        self.ticks = self.ticks.wrapping_add(1);
        self.order[idx] = self.ticks;
    }

    /// Learns or refreshes the reverse path to `peer_hash` from an incoming `path`.
    pub fn learn(&mut self, peer_hash: u8, rx_path: &[u8], snr_q2: i8, now_ms: u32) {
        if rx_path.len() > MAX_PATH_HOPS {
            return;
        }
        let mut rev = [0u8; MAX_PATH_HOPS];
        for (i, &b) in rx_path.iter().rev().enumerate() {
            rev[i] = b;
        }
        let idx = if let Some(i) = self.entries.iter().position(|e| e.valid && e.peer_hash == peer_hash) {
            i
        } else if let Some(i) = self.entries.iter().position(|e| !e.valid) {
            i
        } else {
            self.order
                .iter()
                .enumerate()
                .min_by_key(|(_, &t)| t)
                .map(|(i, _)| i)
                .unwrap_or(0)
        };
        self.entries[idx] = RouteEntry {
            peer_hash,
            path: rev,
            path_len: rx_path.len() as u8,
            snr_q2,
            updated_ms: now_ms,
            valid: true,
        };
        self.touch(idx);
    }

    /// Looks up a cached path, refreshing its LRU position.
    pub fn lookup(&mut self, peer_hash: u8) -> Option<&RouteEntry> {
        let idx = self.entries.iter().position(|e| e.valid && e.peer_hash == peer_hash)?;
        self.touch(idx);
        Some(&self.entries[idx])
    }

    /// Removes the cached route for `peer_hash` (for example after a TX failure).
    pub fn invalidate(&mut self, peer_hash: u8) {
        for e in &mut self.entries {
            if e.valid && e.peer_hash == peer_hash {
                e.valid = false;
            }
        }
    }
}

/// Integer approximation of Semtech AN1200.13 LoRa time-on-air (milliseconds).
pub fn estimate_lora_airtime_ms(
    sf: u8,
    bw_hz: u32,
    cr_denom: u8,
    preamble_syms: u16,
    payload_len: usize,
) -> Result<u32, MeshError> {
    if !(5..=12).contains(&sf) || bw_hz == 0 || !(5..=8).contains(&cr_denom) || payload_len > 255 {
        return Err(MeshError::InvalidArg);
    }
    let t_sym_us = ((1u64 << sf) * 1_000_000) / u64::from(bw_hz);
    let de: i64 = if t_sym_us >= 16_000 { 1 } else { 0 };
    // Preamble duration = (n_preamble + 4.25) * t_sym.
    let pre_us = ((u64::from(preamble_syms) * 4 + 17) * t_sym_us) / 4;
    // Explicit header + CRC assumed.
    let num = 8 * payload_len as i64 - 4 * i64::from(sf) + 28 + 16;
    let den = 4 * (i64::from(sf) - 2 * de);
    let blocks = if num <= 0 { 0 } else { (num + den - 1) / den };
    let payload_syms = 8 + blocks * i64::from(cr_denom);
    let total_us = pre_us + (payload_syms as u64) * t_sym_us;
    Ok(total_us.div_ceil(1_000).max(1) as u32)
}

#[derive(Debug, Clone, Copy, Default)]
struct AirtimeSlot {
    start_ms: u32,
    airtime_ms: u32,
    active: bool,
}

const DUTY_SLOTS: usize = 64;

/// Non-evicting sliding-window airtime budget reserving a percentage for local TX.
#[derive(Debug, Clone)]
pub struct MeshDutyBudget {
    window_ms: u32,
    max_duty_bp: u16,
    local_reserve_pct: u8,
    slots: [AirtimeSlot; DUTY_SLOTS],
}

impl MeshDutyBudget {
    /// Builds a budget (`local_reserve_pct` = 25 stops transit relays at 75%).
    pub fn new(window_ms: u32, max_duty_bp: u16, local_reserve_pct: u8) -> Result<Self, MeshError> {
        if window_ms == 0
            || window_ms >= 0x8000_0000
            || max_duty_bp == 0
            || max_duty_bp > 10_000
            || local_reserve_pct >= 100
        {
            return Err(MeshError::InvalidArg);
        }
        Ok(Self {
            window_ms,
            max_duty_bp,
            local_reserve_pct,
            slots: [AirtimeSlot::default(); DUTY_SLOTS],
        })
    }

    /// Total window airtime budget in milliseconds.
    pub fn total_budget_ms(&self) -> u64 {
        u64::from(self.window_ms) * u64::from(self.max_duty_bp) / 10_000
    }

    /// Relay ceiling in milliseconds (`(100 - local_reserve_pct)%` of total).
    pub fn relay_budget_ms(&self) -> u64 {
        self.total_budget_ms() * u64::from(100 - self.local_reserve_pct) / 100
    }

    /// Live airtime recorded at `now_ms`.
    pub fn used_ms(&self, now_ms: u32) -> u64 {
        self.slots
            .iter()
            .filter(|s| s.active && now_ms.wrapping_sub(s.start_ms) < self.window_ms)
            .map(|s| u64::from(s.airtime_ms))
            .sum()
    }

    fn record(&mut self, now_ms: u32, airtime_ms: u32, cap: u64) -> Result<(), MeshError> {
        if airtime_ms == 0 {
            return Err(MeshError::InvalidArg);
        }
        for s in &mut self.slots {
            if s.active && now_ms.wrapping_sub(s.start_ms) >= self.window_ms {
                s.active = false;
            }
        }
        let used = self.used_ms(now_ms);
        let free = self.slots.iter().position(|s| !s.active);
        if free.is_none() || used + u64::from(airtime_ms) > cap {
            let retry_after_ms = self.estimate_retry(now_ms, airtime_ms, used, cap);
            return Err(MeshError::DutyCycleExceeded { retry_after_ms });
        }
        let idx = free.unwrap();
        self.slots[idx] = AirtimeSlot {
            start_ms: now_ms,
            airtime_ms,
            active: true,
        };
        Ok(())
    }

    fn estimate_retry(&self, now_ms: u32, airtime_ms: u32, used: u64, cap: u64) -> u32 {
        if u64::from(airtime_ms) > cap {
            return u32::MAX;
        }
        let mut best = u32::MAX;
        for cand in self.slots.iter().filter(|s| s.active) {
            let off = self.window_ms - now_ms.wrapping_sub(cand.start_ms);
            let freed: u64 = self
                .slots
                .iter()
                .filter(|s| s.active && self.window_ms - now_ms.wrapping_sub(s.start_ms) <= off)
                .map(|s| u64::from(s.airtime_ms))
                .sum();
            if used - freed + u64::from(airtime_ms) <= cap && off < best {
                best = off;
            }
        }
        best
    }

    /// Charges a transit relay against the `(100 - local_reserve_pct)%` ceiling.
    pub fn check_and_record_relay(&mut self, now_ms: u32, airtime_ms: u32) -> Result<(), MeshError> {
        self.record(now_ms, airtime_ms, self.relay_budget_ms())
    }

    /// Charges a local origination against the full `100%` budget.
    pub fn check_and_record_local(&mut self, now_ms: u32, airtime_ms: u32) -> Result<(), MeshError> {
        self.record(now_ms, airtime_ms, self.total_budget_ms())
    }
}

/// Decision produced when ingesting a received mesh packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RxAction {
    /// Deliver to local application only.
    DeliverLocal(MeshPacket),
    /// Deliver locally and consider relaying (caller must invoke `prepare_relay_tx`).
    DeliverAndRelay(MeshPacket),
    /// Packet is purely for forwarding along a direct or flood path.
    RelayOnly(MeshPacket),
}

/// Stateful MeshCore router combining duplicate suppression, route cache and duty budget.
#[derive(Debug, Clone)]
pub struct MeshRouter {
    self_hash: u8,
    dups: DuplicateTable<64>,
    routes: RouteCache<32>,
    budget: MeshDutyBudget,
}

impl MeshRouter {
    /// Creates a router for node hash `self_hash`.
    pub fn new(self_hash: u8, dup_ttl_ms: u32, budget: MeshDutyBudget) -> Self {
        Self {
            self_hash,
            dups: DuplicateTable::new(dup_ttl_ms),
            routes: RouteCache::new(),
            budget,
        }
    }

    /// Accesses the route cache.
    pub fn routes_mut(&mut self) -> &mut RouteCache<32> {
        &mut self.routes
    }

    /// Accesses the duty budget.
    pub fn budget(&self) -> &MeshDutyBudget {
        &self.budget
    }

    /// Parses and evaluates a received wire packet (always compiled, RX-safe).
    pub fn ingest_rx(&mut self, now_ms: u32, raw: &[u8], snr_q2: i8) -> Result<RxAction, MeshError> {
        let pkt = MeshPacket::decode(raw)?;
        if pkt.route_type.is_flood() && pkt.path().contains(&self.self_hash) {
            return Err(MeshError::LoopDetected);
        }
        if self.dups.check_and_insert(now_ms, &pkt) {
            return Err(MeshError::Duplicate);
        }
        // Learn reverse routes from Advert / Path / Response when a source hash is present.
        if matches!(
            pkt.payload_type,
            PayloadType::Advert | PayloadType::Path | PayloadType::Response
        ) {
            if let Some(&src) = pkt.payload().first() {
                self.routes.learn(src, pkt.path(), snr_q2, now_ms);
            }
        }
        if pkt.route_type.is_direct() {
            if pkt.path_len > 0 && pkt.path[0] == self.self_hash {
                return Ok(RxAction::RelayOnly(pkt));
            }
            return Ok(RxAction::DeliverLocal(pkt));
        }
        if usize::from(pkt.path_len) < MAX_PATH_HOPS {
            Ok(RxAction::DeliverAndRelay(pkt))
        } else {
            Ok(RxAction::DeliverLocal(pkt))
        }
    }

    /// Prepares and budgets a relayed packet (appends `self_hash` on flood, pops
    /// `self_hash` on direct).
    #[cfg(any(test, feature = "tx-lab"))]
    pub fn prepare_relay_tx(
        &mut self,
        permit: &crate::TxPermitToken,
        now_ms: u32,
        airtime_ms: u32,
        pkt: &MeshPacket,
        out: &mut [u8],
    ) -> Result<usize, MeshError> {
        let _ = permit;
        let mut next = pkt.clone();
        if next.route_type.is_flood() {
            if next.path().contains(&self.self_hash) {
                return Err(MeshError::LoopDetected);
            }
            if usize::from(next.path_len) >= MAX_PATH_HOPS {
                return Err(MeshError::PathTooLong);
            }
            next.path[usize::from(next.path_len)] = self.self_hash;
            next.path_len += 1;
        } else if next.path_len > 0 && next.path[0] == self.self_hash {
            let rem = usize::from(next.path_len) - 1;
            next.path.copy_within(1..usize::from(next.path_len), 0);
            next.path_len = rem as u8;
        } else {
            return Err(MeshError::InvalidArg);
        }
        let n = next.encoded_len();
        if out.len() < n {
            return Err(MeshError::BufferTooSmall);
        }
        self.budget.check_and_record_relay(now_ms, airtime_ms)?;
        next.encode(out)
    }

    /// Prepares and budgets a locally originated packet (may use the 25% reserve).
    #[cfg(any(test, feature = "tx-lab"))]
    pub fn originate_tx(
        &mut self,
        permit: &crate::TxPermitToken,
        now_ms: u32,
        airtime_ms: u32,
        pkt: &MeshPacket,
        out: &mut [u8],
    ) -> Result<usize, MeshError> {
        let _ = permit;
        let n = pkt.encoded_len();
        if out.len() < n {
            return Err(MeshError::BufferTooSmall);
        }
        self.budget.check_and_record_local(now_ms, airtime_ms)?;
        let written = pkt.encode(out)?;
        // Record our own packet so looped echoes are suppressed immediately.
        self.dups.check_and_insert(now_ms, pkt);
        Ok(written)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::TxPermitToken;

    fn make_router() -> MeshRouter {
        let budget = MeshDutyBudget::new(100_000, 1_000, 25).unwrap(); // 10 s total, 7.5 s relay
        MeshRouter::new(0x55, 10_000, budget)
    }

    #[test]
    fn duplicate_catches_reheard_flood_with_mutated_path() {
        let mut r = make_router();
        let p1 = MeshPacket::new(RouteType::Flood, PayloadType::TxtMsg, None, &[0x11], b"hello").unwrap();
        let p2 = MeshPacket::new(
            RouteType::TransportFlood,
            PayloadType::TxtMsg,
            Some([9, 8]),
            &[0x22, 0x33],
            b"hello",
        )
        .unwrap();
        let mut b1 = [0u8; 64];
        let mut b2 = [0u8; 64];
        let n1 = p1.encode(&mut b1).unwrap();
        let n2 = p2.encode(&mut b2).unwrap();
        assert!(matches!(r.ingest_rx(0, &b1[..n1], 10), Ok(RxAction::DeliverAndRelay(_))));
        assert_eq!(r.ingest_rx(500, &b2[..n2], 12), Err(MeshError::Duplicate));
    }

    #[test]
    fn loop_detection_and_direct_pop() {
        let mut r = make_router();
        let looped = MeshPacket::new(RouteType::Flood, PayloadType::TxtMsg, None, &[0x11, 0x55], b"x").unwrap();
        let mut buf = [0u8; 64];
        let n = looped.encode(&mut buf).unwrap();
        assert_eq!(r.ingest_rx(0, &buf[..n], 0), Err(MeshError::LoopDetected));

        let direct = MeshPacket::new(RouteType::Direct, PayloadType::TxtMsg, None, &[0x55, 0x77], b"y").unwrap();
        let n = direct.encode(&mut buf).unwrap();
        let RxAction::RelayOnly(rx) = r.ingest_rx(100, &buf[..n], 4).unwrap() else {
            panic!("expected relay");
        };
        let mut out = [0u8; 64];
        let m = r
            .prepare_relay_tx(&TxPermitToken::acquire_lab_only(), 100, 100, &rx, &mut out)
            .unwrap();
        let forwarded = MeshPacket::decode(&out[..m]).unwrap();
        assert_eq!(forwarded.path(), &[0x77]);
    }

    #[test]
    fn relay_stops_at_75_pct_leaving_25_pct_local_reserve() {
        let mut r = make_router();
        let permit = TxPermitToken::acquire_lab_only();
        let flood = MeshPacket::new(RouteType::Flood, PayloadType::TxtMsg, None, &[0x01], b"a").unwrap();
        let mut out = [0u8; 64];
        r.prepare_relay_tx(&permit, 0, 7_500, &flood, &mut out).unwrap();
        assert!(matches!(
            r.prepare_relay_tx(&permit, 10, 1, &flood, &mut out),
            Err(MeshError::DutyCycleExceeded { .. })
        ));
        // Local origination can still use the reserved 2.5 s.
        let local = MeshPacket::new(RouteType::Flood, PayloadType::TxtMsg, None, &[], b"loc").unwrap();
        r.originate_tx(&permit, 20, 2_500, &local, &mut out).unwrap();
        assert!(matches!(
            r.originate_tx(&permit, 30, 1, &local, &mut out),
            Err(MeshError::DutyCycleExceeded { .. })
        ));
    }

    #[test]
    fn route_cache_learns_reversed_path_and_invalidates() {
        let mut c = RouteCache::<2>::new();
        c.learn(0xAA, &[0x01, 0x02, 0x03], 8, 100);
        c.learn(0xBB, &[0x04], 4, 200);
        assert_eq!(c.lookup(0xAA).unwrap().path(), &[0x03, 0x02, 0x01]);
        // 0xAA was just touched, so adding 0xCC evicts 0xBB.
        c.learn(0xCC, &[0x05], 2, 300);
        assert!(c.lookup(0xBB).is_none());
        assert!(c.lookup(0xAA).is_some());
        c.invalidate(0xAA);
        assert!(c.lookup(0xAA).is_none());
    }

    #[test]
    fn airtime_estimate_sane() {
        let sf7 = estimate_lora_airtime_ms(7, 125_000, 5, 8, 20).unwrap();
        let sf12 = estimate_lora_airtime_ms(12, 125_000, 5, 8, 20).unwrap();
        assert!(sf7 > 30 && sf7 < 100, "sf7={sf7}");
        assert!(sf12 > 1_000 && sf12 < 2_000, "sf12={sf12}");
    }
}
