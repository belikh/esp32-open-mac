//! Real-time LTE uplink `HARQ`, Timing Advance (`N_TA`), and half-duplex FDD retune scheduler.
//!
//! Implements:
//! - FDD synchronous `HARQ`: `8` processes, `k_PUSCH = 4`, `k_PHICH = 4`, `k_RAR = 6` (`Msg3`).
//! - TDD UL/DL configurations `0..=6`: TS 36.213 Tables 8-1 / 8-2 / 8.3-1 process counts,
//!   `k_PUSCH`, and `k_PHICH`.
//! - `RV` sequence `0 -> 2 -> 3 -> 1` and `NDI` toggle handling.
//! - Timing Advance accumulation (`N_TA` in `0..=1282` steps of `16 * T_s`, plus `N_TA_offset`).
//! - [`RetunePlan`] generation for Band 7 half-duplex FDD (`120 MHz` delta) versus TDD (`0 MHz`).

use crate::ul::bands::{tdd_subframe_direction, DuplexMode, LteBandSpec, SubframeDirection};
use crate::{LteError, LteResult};

/// Number of synchronous uplink HARQ processes in FDD mode (3GPP TS 36.213 §8).
pub const FDD_HARQ_PROCESSES: usize = 8;
/// Maximum number of tracked uplink HARQ processes across FDD and TDD configs.
pub const MAX_HARQ_PROCESSES: usize = 8;

/// FDD grant-to-PUSCH offset (`n -> n + 4`).
pub const FDD_K_PUSCH: u8 = 4;
/// FDD PUSCH-to-PHICH offset (`n -> n + 4`).
pub const FDD_K_PHICH: u8 = 4;
/// FDD RAR-to-Msg3 offset (`n -> n + 6`, TS 36.213 §6.1.1).
pub const FDD_K_RAR: u8 = 6;

/// Redundancy version cycling sequence (3GPP TS 36.321 §5.4.2.2).
pub const RV_SEQUENCE: [u8; 4] = [0, 2, 3, 1];

/// Maximum 11-bit RAR Timing Advance index (`0..=1282`, step = `16 * T_s`).
pub const N_TA_MAX: u16 = 1282;
/// Neutral 6-bit MAC CE Timing Advance command (`T_A = 31` => delta `0`).
pub const TA_CMD_NEUTRAL: u8 = 31;
/// Base timing offset `N_TA_offset` in `T_s` units for frame structure type 1 (FDD).
pub const N_TA_OFFSET_FDD: u32 = 0;
/// Base timing offset `N_TA_offset` in `T_s` units for frame structure type 2 (TDD, TS 36.211 §8.1).
pub const N_TA_OFFSET_TDD: u32 = 624;

/// Number of subframes in one 10-bit SFN wrap cycle (`1024 * 10 = 10_240`).
const ABS_SF_MOD: u32 = 10_240;

/// TS 36.213 Table 8-1 number of synchronous UL HARQ processes for TDD configs `0..=6`.
const TDD_HARQ_PROCS: [u8; 7] = [7, 4, 2, 3, 2, 1, 6];

/// TS 36.213 Table 8-2 primary grant offset `k_PUSCH` indexed by `[tdd_config][dl_or_s_subframe]`.
///
/// For Config 0, `sf 1` and `sf 6` carry the primary `k = 6` (`UL_index` can also schedule `k = 7`).
const TDD_K_PUSCH_TABLE: [[Option<u8>; 10]; 7] = [
    // Config 0: sf 0->4(U), sf 1->7(U), sf 5->9(U), sf 6->2(U)
    [Some(4), Some(6), None, None, None, Some(4), Some(6), None, None, None],
    // Config 1: sf 1->7(U), sf 4->8(U), sf 6->2(U), sf 9->3(U)
    [None, Some(6), None, None, Some(4), None, Some(6), None, None, Some(4)],
    // Config 2: sf 3->7(U), sf 8->2(U)
    [None, None, None, Some(4), None, None, None, None, Some(4), None],
    // Config 3: sf 0->4(U), sf 8->2(U), sf 9->3(U)
    [Some(4), None, None, None, None, None, None, None, Some(4), Some(4)],
    // Config 4: sf 8->2(U), sf 9->3(U)
    [None, None, None, None, None, None, None, None, Some(4), Some(4)],
    // Config 5: sf 8->2(U)
    [None, None, None, None, None, None, None, None, Some(4), None],
    // Config 6: sf 0->7(U), sf 1->8(U), sf 5->2(U), sf 6->3(U), sf 9->4(U)
    [Some(7), Some(7), None, None, None, Some(7), Some(7), None, None, Some(5)],
];

/// TS 36.213 Table 8.3-1 offset `k_PHICH` indexed by `[tdd_config][ul_subframe]`.
///
/// PHICH for a PUSCH transmitted in subframe `n` arrives in subframe `(n + k_PHICH) mod 10`.
const TDD_K_PHICH_TABLE: [[Option<u8>; 10]; 7] = [
    // Config 0: U = 2, 3, 4, 7, 8, 9
    [None, None, Some(4), Some(7), Some(6), None, None, Some(4), Some(7), Some(6)],
    // Config 1: U = 2, 3, 7, 8
    [None, None, Some(4), Some(6), None, None, None, Some(4), Some(6), None],
    // Config 2: U = 2, 7
    [None, None, Some(6), None, None, None, None, Some(6), None, None],
    // Config 3: U = 2, 3, 4
    [None, None, Some(6), Some(6), Some(6), None, None, None, None, None],
    // Config 4: U = 2, 3
    [None, None, Some(6), Some(6), None, None, None, None, None, None],
    // Config 5: U = 2
    [None, None, Some(6), None, None, None, None, None, None, None],
    // Config 6: U = 2, 3, 4, 7, 8
    [None, None, Some(4), Some(6), Some(6), None, None, Some(4), Some(7), None],
];

/// Returns the number of synchronous UL HARQ processes for `tdd_config` (`0..=6`).
pub fn tdd_harq_process_count(tdd_config: u8) -> LteResult<u8> {
    TDD_HARQ_PROCS
        .get(tdd_config as usize)
        .copied()
        .ok_or(LteError::InvalidArg)
}

/// Returns `k_PUSCH` from DL/S subframe `dl_sf` (`0..=9`) for `tdd_config` (`0..=6`).
pub fn tdd_k_pusch(tdd_config: u8, dl_sf: u8) -> LteResult<Option<u8>> {
    if tdd_config > 6 || dl_sf > 9 {
        return Err(LteError::InvalidArg);
    }
    Ok(TDD_K_PUSCH_TABLE[tdd_config as usize][dl_sf as usize])
}

/// Returns `k_PHICH` from UL subframe `ul_sf` (`0..=9`) for `tdd_config` (`0..=6`).
pub fn tdd_k_phich(tdd_config: u8, ul_sf: u8) -> LteResult<Option<u8>> {
    if tdd_config > 6 || ul_sf > 9 {
        return Err(LteError::InvalidArg);
    }
    Ok(TDD_K_PHICH_TABLE[tdd_config as usize][ul_sf as usize])
}

/// Converts `(sfn, subframe)` to absolute subframe number `0..10_240`.
#[inline]
const fn to_abs_sf(sfn: u16, sf: u8) -> u32 {
    ((sfn as u32) % 1024) * 10 + (sf as u32)
}

/// Converts absolute subframe number back to `(sfn, subframe)`.
#[inline]
const fn from_abs_sf(abs_sf: u32) -> (u16, u8) {
    let wrapped = abs_sf % ABS_SF_MOD;
    ((wrapped / 10) as u16, (wrapped % 10) as u8)
}

/// Uplink grant descriptor supplied by DCI `0` or a Random Access Response (`RAR`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UlGrant {
    pub prb_start: u8,
    pub prb_len: u8,
    pub mcs: u8,
    pub ndi: bool,
    /// Explicit redundancy version override; when `None`, the scheduler cycles `0 -> 2 -> 3 -> 1`.
    pub rv_idx: Option<u8>,
    /// `true` for RAR `Msg3` grant.
    pub is_rar: bool,
    /// 2-bit TPC field.
    pub tpc: u8,
}

/// RF retune and timing-advance directive emitted for a scheduled uplink transmission.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RetunePlan {
    pub band: u8,
    pub duplex: DuplexMode,
    pub from_freq_mhz: u16,
    pub to_freq_mhz: u16,
    pub delta_mhz: u16,
    pub tx_subframe_abs: u32,
    pub retune_lead_us: u16,
    pub needs_retune: bool,
    pub ta_advance_ts: u32,
    pub tx_supported: bool,
}

/// Per-process uplink HARQ tracking state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UlHarqProcess {
    pub pid: u8,
    pub active: bool,
    pub has_tx: bool,
    pub last_ndi: bool,
    pub rv_step: u8,
    pub retx_count: u8,
    pub max_retx: u8,
    pub last_tx_abs_sf: Option<u32>,
    pub pending_tx_abs_sf: Option<u32>,
    pub expected_phich_abs_sf: Option<u32>,
    pub grant: Option<UlGrant>,
    pub last_phich_ack: Option<bool>,
}

impl UlHarqProcess {
    const fn empty(pid: u8, max_retx: u8) -> Self {
        Self {
            pid,
            active: false,
            has_tx: false,
            last_ndi: false,
            rv_step: 0,
            retx_count: 0,
            max_retx,
            last_tx_abs_sf: None,
            pending_tx_abs_sf: None,
            expected_phich_abs_sf: None,
            grant: None,
            last_phich_ack: None,
        }
    }
}

/// Scheduled uplink transmission emitted by [`UlHarqScheduler`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScheduledUlTx {
    pub abs_sf: u32,
    pub sfn: u16,
    pub subframe: u8,
    pub pid: u8,
    pub rv_idx: u8,
    pub is_retx: bool,
    pub is_rar_msg3: bool,
    pub grant: UlGrant,
    pub n_ta_steps: u16,
    pub ta_offset_ts: u32,
    pub retune: RetunePlan,
}

/// Real-time uplink `HARQ`, Timing Advance, and half-duplex FDD retune scheduler.
#[derive(Clone, Debug)]
pub struct UlHarqScheduler {
    band: &'static LteBandSpec,
    tdd_config: Option<u8>,
    dl_freq_mhz: u16,
    ul_freq_mhz: u16,
    retune_lead_us: u16,
    proc_count: u8,
    n_ta_steps: u16,
    n_ta_offset_ts: u32,
    processes: [UlHarqProcess; MAX_HARQ_PROCESSES],
}

impl UlHarqScheduler {
    /// Creates a scheduler bound to `band`, optional `tdd_config` (`0..=6` for TDD, `None` for FDD),
    /// carrier frequencies, and half-duplex LO fast-lock lead time in microseconds.
    pub fn new(
        band: &'static LteBandSpec,
        tdd_config: Option<u8>,
        dl_freq_mhz: u16,
        ul_freq_mhz: u16,
        retune_lead_us: u16,
    ) -> LteResult<Self> {
        let (proc_count, n_ta_offset_ts) = match (band.duplex, tdd_config) {
            (DuplexMode::Fdd, None) => (FDD_HARQ_PROCESSES as u8, N_TA_OFFSET_FDD),
            (DuplexMode::Tdd, Some(cfg)) => (tdd_harq_process_count(cfg)?, N_TA_OFFSET_TDD),
            _ => return Err(LteError::InvalidArg),
        };
        if !band.contains_dl_mhz(dl_freq_mhz) || !band.contains_ul_mhz(ul_freq_mhz) {
            return Err(LteError::InvalidArg);
        }
        let processes = [
            UlHarqProcess::empty(0, 3),
            UlHarqProcess::empty(1, 3),
            UlHarqProcess::empty(2, 3),
            UlHarqProcess::empty(3, 3),
            UlHarqProcess::empty(4, 3),
            UlHarqProcess::empty(5, 3),
            UlHarqProcess::empty(6, 3),
            UlHarqProcess::empty(7, 3),
        ];
        Ok(Self {
            band,
            tdd_config,
            dl_freq_mhz,
            ul_freq_mhz,
            retune_lead_us,
            proc_count,
            n_ta_steps: 0,
            n_ta_offset_ts,
            processes,
        })
    }

    /// Sets the maximum number of HARQ retransmissions for every process.
    pub fn set_max_retx(&mut self, max_retx: u8) {
        for proc_state in &mut self.processes {
            proc_state.max_retx = max_retx;
        }
    }

    /// Number of active HARQ processes (`8` for FDD, TS 36.213 Table 8-1 for TDD).
    #[inline]
    pub const fn process_count(&self) -> u8 {
        self.proc_count
    }

    /// Current accumulated Timing Advance index `N_TA / 16` (`0..=1282`).
    #[inline]
    pub const fn ta_steps(&self) -> u16 {
        self.n_ta_steps
    }

    /// Total uplink timing advance `N_TA + N_TA_offset` in `T_s` samples (`30.72 MHz` ticks).
    #[inline]
    pub const fn ta_total_ts(&self) -> u32 {
        (self.n_ta_steps as u32) * 16 + self.n_ta_offset_ts
    }

    /// Inspects HARQ process `pid`.
    pub fn process(&self, pid: u8) -> Option<&UlHarqProcess> {
        if pid >= self.proc_count {
            return None;
        }
        Some(&self.processes[pid as usize])
    }

    /// Applies an 11-bit `RAR` Timing Advance value (`0..=1282`), returning total `T_s` advance.
    pub fn apply_rar_ta(&mut self, ta_11bit: u16) -> LteResult<u32> {
        if ta_11bit > N_TA_MAX {
            return Err(LteError::InvalidArg);
        }
        self.n_ta_steps = ta_11bit;
        Ok(self.ta_total_ts())
    }

    /// Applies a 6-bit MAC CE Timing Advance command (`0..=63`, delta `(cmd - 31) * 16 * T_s`),
    /// clamping `N_TA` to `0..=1282 * 16 * T_s`.
    pub fn apply_ta_command(&mut self, ta_cmd_6bit: u8) -> LteResult<u32> {
        if ta_cmd_6bit > 63 {
            return Err(LteError::InvalidArg);
        }
        let delta = (ta_cmd_6bit as i32) - (TA_CMD_NEUTRAL as i32);
        let updated = (self.n_ta_steps as i32 + delta).clamp(0, N_TA_MAX as i32);
        self.n_ta_steps = updated as u16;
        Ok(self.ta_total_ts())
    }

    /// Builds a [`RetunePlan`] for transmitting in `tx_abs_sf`.
    pub fn plan_retune(&self, tx_abs_sf: u32) -> RetunePlan {
        let delta = self.dl_freq_mhz.abs_diff(self.ul_freq_mhz);
        let needs_retune = delta != 0;
        RetunePlan {
            band: self.band.band,
            duplex: self.band.duplex,
            from_freq_mhz: self.dl_freq_mhz,
            to_freq_mhz: self.ul_freq_mhz,
            delta_mhz: delta,
            tx_subframe_abs: tx_abs_sf,
            retune_lead_us: if needs_retune { self.retune_lead_us } else { 0 },
            needs_retune,
            ta_advance_ts: self.ta_total_ts(),
            tx_supported: self.band.esp32s3_ul_supported,
        }
    }

    /// Maps an uplink subframe to its synchronous HARQ process ID.
    fn pid_for_tx_abs_sf(&self, tx_abs_sf: u32) -> LteResult<u8> {
        match self.tdd_config {
            None => Ok((tx_abs_sf % (FDD_HARQ_PROCESSES as u32)) as u8),
            Some(cfg) => {
                // Assign TDD UL subframes sequentially modulo the config's HARQ process count.
                let mut ul_index = 0u32;
                let frame = tx_abs_sf / 10;
                let sf = (tx_abs_sf % 10) as u8;
                let mut ul_per_frame = 0u32;
                for s in 0..10u8 {
                    if tdd_subframe_direction(cfg, s)? == SubframeDirection::Uplink {
                        if s < sf {
                            ul_index += 1;
                        }
                        ul_per_frame += 1;
                    }
                }
                let global_ul = frame * ul_per_frame + ul_index;
                Ok((global_ul % (self.proc_count as u32)) as u8)
            }
        }
    }

    /// Computes grant-to-PUSCH offset `k_PUSCH` for a grant received in `rx_sf`.
    fn k_pusch_for_rx_sf(&self, rx_sf: u8, is_rar: bool) -> LteResult<u8> {
        if rx_sf > 9 {
            return Err(LteError::InvalidArg);
        }
        match self.tdd_config {
            None => Ok(if is_rar { FDD_K_RAR } else { FDD_K_PUSCH }),
            Some(cfg) => {
                if is_rar {
                    // TS 36.213 §6.1.1: first UL subframe at least 6 subframes after RAR reception.
                    for k in 6..=15u8 {
                        let target_sf = (rx_sf + k) % 10;
                        if tdd_subframe_direction(cfg, target_sf)? == SubframeDirection::Uplink {
                            return Ok(k);
                        }
                    }
                    Err(LteError::Unsupported)
                } else {
                    tdd_k_pusch(cfg, rx_sf)?.ok_or(LteError::InvalidState)
                }
            }
        }
    }

    /// Computes PUSCH-to-PHICH offset `k_PHICH` for an uplink transmission in `tx_sf`.
    fn k_phich_for_tx_sf(&self, tx_sf: u8) -> LteResult<u8> {
        if tx_sf > 9 {
            return Err(LteError::InvalidArg);
        }
        match self.tdd_config {
            None => Ok(FDD_K_PHICH),
            Some(cfg) => tdd_k_phich(cfg, tx_sf)?.ok_or(LteError::InvalidState),
        }
    }

    /// Applies a `RAR` Timing Advance command and schedules `Msg3` transmission.
    pub fn schedule_rar_grant(
        &mut self,
        rx_sfn: u16,
        rx_sf: u8,
        rar_ta: u16,
        mut grant: UlGrant,
    ) -> LteResult<ScheduledUlTx> {
        self.apply_rar_ta(rar_ta)?;
        grant.is_rar = true;
        self.schedule_grant_inner(rx_sfn, rx_sf, grant, true)
    }

    /// Schedules a new transmission (on `NDI` toggle) or adaptive retransmission (same `NDI`)
    /// for a DCI `0` uplink grant received in `(rx_sfn, rx_sf)`.
    pub fn on_ul_grant(
        &mut self,
        rx_sfn: u16,
        rx_sf: u8,
        grant: UlGrant,
    ) -> LteResult<ScheduledUlTx> {
        self.schedule_grant_inner(rx_sfn, rx_sf, grant, grant.is_rar)
    }

    fn schedule_grant_inner(
        &mut self,
        rx_sfn: u16,
        rx_sf: u8,
        grant: UlGrant,
        is_rar: bool,
    ) -> LteResult<ScheduledUlTx> {
        if rx_sf > 9 {
            return Err(LteError::InvalidArg);
        }
        let k_pusch = self.k_pusch_for_rx_sf(rx_sf, is_rar)?;
        let rx_abs = to_abs_sf(rx_sfn, rx_sf);
        let tx_abs = (rx_abs + u32::from(k_pusch)) % ABS_SF_MOD;
        let (tx_sfn, tx_sf) = from_abs_sf(tx_abs);
        let pid = self.pid_for_tx_abs_sf(tx_abs)?;
        let k_phich = self.k_phich_for_tx_sf(tx_sf)?;
        let phich_abs = (tx_abs + u32::from(k_phich)) % ABS_SF_MOD;

        let proc_state = &mut self.processes[pid as usize];
        let is_new_tx = is_rar || !proc_state.has_tx || grant.ndi != proc_state.last_ndi;
        let (rv_idx, is_retx) = if is_new_tx {
            proc_state.rv_step = 0;
            proc_state.retx_count = 0;
            proc_state.last_ndi = grant.ndi;
            proc_state.has_tx = true;
            let rv = grant.rv_idx.map_or(RV_SEQUENCE[0], |v| v & 3);
            (rv, false)
        } else {
            let next_step = (proc_state.rv_step + 1) & 3;
            proc_state.rv_step = next_step;
            proc_state.retx_count = proc_state.retx_count.saturating_add(1);
            let rv = grant
                .rv_idx
                .map_or(RV_SEQUENCE[next_step as usize], |v| v & 3);
            (rv, true)
        };

        proc_state.active = true;
        proc_state.pending_tx_abs_sf = Some(tx_abs);
        proc_state.expected_phich_abs_sf = Some(phich_abs);
        proc_state.grant = Some(grant);
        proc_state.last_phich_ack = None;

        Ok(ScheduledUlTx {
            abs_sf: tx_abs,
            sfn: tx_sfn,
            subframe: tx_sf,
            pid,
            rv_idx,
            is_retx,
            is_rar_msg3: is_rar,
            grant,
            n_ta_steps: self.n_ta_steps,
            ta_offset_ts: self.n_ta_offset_ts,
            retune: self.plan_retune(tx_abs),
        })
    }

    /// Handles a `PHICH` `ACK` (`true`) or `NACK` (`false`) received in `(rx_sfn, rx_sf)`.
    ///
    /// Returns `Some(ScheduledUlTx)` when a `NACK` triggers a synchronous retransmission within
    /// `max_retx`, or `None` on `ACK`, no matching process, or retry exhaustion.
    pub fn on_phich(
        &mut self,
        rx_sfn: u16,
        rx_sf: u8,
        ack: bool,
    ) -> LteResult<Option<ScheduledUlTx>> {
        if rx_sf > 9 {
            return Err(LteError::InvalidArg);
        }
        let rx_abs = to_abs_sf(rx_sfn, rx_sf);
        let match_pid = self
            .processes
            .iter()
            .take(self.proc_count as usize)
            .find(|p| p.active && p.expected_phich_abs_sf == Some(rx_abs))
            .map(|p| p.pid);

        let Some(pid) = match_pid else {
            return Ok(None);
        };

        if ack {
            let p = &mut self.processes[pid as usize];
            p.active = false;
            p.pending_tx_abs_sf = None;
            p.expected_phich_abs_sf = None;
            p.last_phich_ack = Some(true);
            return Ok(None);
        }

        let max_retx = self.processes[pid as usize].max_retx;
        let retx_count = self.processes[pid as usize].retx_count;
        if retx_count >= max_retx {
            let p = &mut self.processes[pid as usize];
            p.active = false;
            p.pending_tx_abs_sf = None;
            p.expected_phich_abs_sf = None;
            p.last_phich_ack = Some(false);
            return Ok(None);
        }

        let k_pusch = self.k_pusch_for_rx_sf(rx_sf, false)?;
        let tx_abs = (rx_abs + u32::from(k_pusch)) % ABS_SF_MOD;
        let (tx_sfn, tx_sf) = from_abs_sf(tx_abs);
        let k_phich = self.k_phich_for_tx_sf(tx_sf)?;
        let next_phich_abs = (tx_abs + u32::from(k_phich)) % ABS_SF_MOD;

        let p = &mut self.processes[pid as usize];
        let Some(grant) = p.grant else {
            return Ok(None);
        };
        let next_step = (p.rv_step + 1) & 3;
        p.rv_step = next_step;
        p.retx_count = p.retx_count.saturating_add(1);
        p.pending_tx_abs_sf = Some(tx_abs);
        p.expected_phich_abs_sf = Some(next_phich_abs);
        p.last_phich_ack = Some(false);
        let rv_idx = RV_SEQUENCE[next_step as usize];

        Ok(Some(ScheduledUlTx {
            abs_sf: tx_abs,
            sfn: tx_sfn,
            subframe: tx_sf,
            pid,
            rv_idx,
            is_retx: true,
            is_rar_msg3: false,
            grant,
            n_ta_steps: self.n_ta_steps,
            ta_offset_ts: self.n_ta_offset_ts,
            retune: self.plan_retune(tx_abs),
        }))
    }

    /// Consumes and returns the scheduled uplink transmission due at `(sfn, sf)`, if any.
    pub fn poll_tx(&mut self, sfn: u16, sf: u8) -> Option<ScheduledUlTx> {
        if sf > 9 {
            return None;
        }
        let target = to_abs_sf(sfn, sf);
        let match_pid = self
            .processes
            .iter()
            .take(self.proc_count as usize)
            .find(|p| p.active && p.pending_tx_abs_sf == Some(target))
            .map(|p| p.pid)?;

        let p = &mut self.processes[match_pid as usize];
        let grant = p.grant?;
        let rv_idx = if p.retx_count == 0 {
            grant.rv_idx.map_or(RV_SEQUENCE[0], |v| v & 3)
        } else {
            RV_SEQUENCE[p.rv_step as usize]
        };
        let is_retx = p.retx_count > 0;
        let is_rar_msg3 = grant.is_rar && p.retx_count == 0;
        p.pending_tx_abs_sf = None;
        p.last_tx_abs_sf = Some(target);

        Some(ScheduledUlTx {
            abs_sf: target,
            sfn: sfn % 1024,
            subframe: sf,
            pid: match_pid,
            rv_idx,
            is_retx,
            is_rar_msg3,
            grant,
            n_ta_steps: self.n_ta_steps,
            ta_offset_ts: self.n_ta_offset_ts,
            retune: self.plan_retune(target),
        })
    }
}
