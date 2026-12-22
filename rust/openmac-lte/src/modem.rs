//! Production zero-heap LTE Release 8/9 UE modem engine (`LteModem`).
//!
//! Composes the L2/L3 protocol state machine ([`LteUe`]), real-time uplink `HARQ` / Timing Advance
//! scheduler ([`UlHarqScheduler`]), TS 36.213 uplink power control ([`UlPowerControl`]),
//! discovered cell metadata ([`CellInfo`]), 3GPP supervision timers ([`ModemTimers`]), and
//! operational telemetry ([`ModemStats`]) into a single `#![no_std]` zero-heap structure.
//!
//! On ESP32-S3 targets, allocate `LteModem` directly in PSRAM via [`LteModem::init_in_place`] so
//! the ~20 KiB of embedded RLC AM reassembly/retransmission buffers never touch the task stack.
//!
//! All uplink RF waveform synthesis helpers (`synthesize_prach_iq`, `modulate_ul_subframe`) are
//! strictly gated behind `#[cfg(feature = "tx-lab")]` and require a [`TxPermitToken`], leaving
//! zero transmit synthesis symbols in default firmware builds.

use crate::phy::pdcch_pdsch::Dci0Grant;
use crate::stack::l2::{
    mac_demux_pdu, mac_mux_pdu, MacDirection, MacRar, MacSduSlice, MacShortBsr, RarUlGrant20,
    LCID_DL_TA_CMD, LCID_UL_SHORT_BSR, MAX_MAC_SDUS,
};
use crate::stack::nas::{EmmInformation, MAX_NETWORK_NAME_LEN};
use crate::stack::plmn::lookup_operator;
use crate::stack::traits::{
    AuthOutcome, BearerInfo, IpSink, MibInfo, NasSecurity, PdcpSecurity, PlmnId, UsimAuth,
};
use crate::stack::ue::{LteUe, UeConfig, UeState};
use crate::stack::uper::{Sib1, Sib2, TddSib1Config};
use crate::ul::bands::{band_by_number, DuplexMode};
use crate::ul::harq::{ScheduledUlTx, UlGrant, UlHarqScheduler, UlPowerControl};
use crate::ul::prach::{
    prach_freq_offset_bins, PrachConfig, PrachFormat, PrachRootSpec, PRACH_NUM_PREAMBLES,
};
use crate::{LteError, LteResult};

#[cfg(feature = "tx-lab")]
use crate::phy::fft::CyclicPrefix;
#[cfg(feature = "tx-lab")]
use crate::phy::math::Complex32;
#[cfg(feature = "tx-lab")]
use crate::phy::pdcch_pdsch::{lookup_tbs_bits, mcs_to_mod_itbs_ul};
#[cfg(feature = "tx-lab")]
use crate::ul::harq::scale_and_clip_to_dac10;
#[cfg(feature = "tx-lab")]
use crate::ul::prach::synthesize_prach_tx;
#[cfg(feature = "tx-lab")]
use crate::ul::pusch::{pusch_tx_subframe, PuschConfig, PuschTxScratch};
#[cfg(feature = "tx-lab")]
use crate::ul::TxPermitToken;

/// Default maximum DRB1 RLC AM PDU payload size (bytes).
///
/// At `140` bytes per segment (138 data bytes), a full `1500`-byte IPv4 MTU packet fits inside
/// `11` RLC AM segments (`<= RLC_AM_SLOTS = 16`).
pub const DEFAULT_DRB_PDU_BYTES: usize = 140;

/// Default 3GPP TS 36.331 `T300` duration (RRC connection establishment, ms).
pub const DEFAULT_T300_MS: u32 = 1_000;
/// Default 3GPP TS 36.331 `T301` duration (RRC connection re-establishment, ms).
pub const DEFAULT_T301_MS: u32 = 1_000;
/// Default 3GPP TS 24.301 `T3410` duration (EMM Attach supervision, ms).
pub const DEFAULT_T3410_MS: u32 = 15_000;
/// Default 3GPP TS 24.301 `T3411` duration (EMM Attach retry backoff, ms).
pub const DEFAULT_T3411_MS: u32 = 10_000;
/// Default 3GPP TS 24.301 `T3421` duration (EMM Detach supervision, ms).
pub const DEFAULT_T3421_MS: u32 = 15_000;
/// Default RRC connected inactivity release timer (ms).
pub const DEFAULT_INACTIVITY_MS: u32 = 30_000;
/// Default half-duplex FDD RFPLL fast-lock retune lead time (microseconds).
pub const DEFAULT_FDD_RETUNE_LEAD_US: u16 = 150;

/// 3GPP TS 36.321 Table 6.1.3.1-1 upper bounds (bytes) for BSR indices `0..=62` (`63` is `> 150000`).
const BSR_UPPER_BYTES: [u32; 63] = [
    0, 10, 12, 14, 17, 19, 22, 26, 31, 36, 42, 49, 57, 67, 78, 91, 107, 125, 146, 171, 200, 234,
    274, 321, 376, 440, 515, 603, 706, 826, 967, 1_132, 1_326, 1_552, 1_817, 2_127, 2_490, 2_915,
    3_413, 3_995, 4_677, 5_476, 6_411, 7_505, 8_787, 10_287, 12_043, 14_099, 16_507, 19_325,
    22_624, 26_487, 31_009, 36_304, 42_502, 49_759, 58_255, 68_201, 79_846, 93_479, 109_439,
    128_125, 150_000,
];

/// Converts a buffered byte count to its 6-bit 3GPP TS 36.321 Table 6.1.3.1-1 BSR index (`0..=63`).
pub const fn bsr_index_for_bytes(bytes: u32) -> u8 {
    let mut i = 0usize;
    while i < BSR_UPPER_BYTES.len() {
        if bytes <= BSR_UPPER_BYTES[i] {
            return i as u8;
        }
        i += 1;
    }
    63
}

/// Top-level lifecycle state of [`LteModem`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LteModemState {
    Idle,
    Scanning,
    CellSelected,
    RandomAccess,
    RrcConnecting,
    RrcConnected,
    NasAuthenticating,
    NasSecured,
    Attached(BearerInfo),
    Detaching,
}

impl LteModemState {
    /// Returns `true` when an EPS default bearer is active.
    #[inline]
    pub const fn is_attached(self) -> bool {
        matches!(self, Self::Attached(_))
    }

    /// Returns the active [`BearerInfo`] when in [`LteModemState::Attached`].
    #[inline]
    pub const fn bearer(self) -> Option<BearerInfo> {
        match self {
            Self::Attached(b) => Some(b),
            _ => None,
        }
    }

    /// Returns a concise static label suitable for logs and CLI status output.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Idle => "IDLE",
            Self::Scanning => "SCANNING",
            Self::CellSelected => "CELL_SELECTED",
            Self::RandomAccess => "RANDOM_ACCESS",
            Self::RrcConnecting => "RRC_CONNECTING",
            Self::RrcConnected => "RRC_CONNECTED",
            Self::NasAuthenticating => "NAS_AUTHENTICATING",
            Self::NasSecured => "NAS_SECURED",
            Self::Attached(_) => "ATTACHED",
            Self::Detaching => "DETACHING",
        }
    }
}

/// Discovered serving cell RF, broadcast (`MIB`/`SIB1`/`SIB2`), and operator display metadata.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct CellInfo {
    /// Downlink centre frequency in MHz (e.g. `1842`, `2350`, `2650`).
    pub freq_mhz: u16,
    /// Downlink E-UTRA Absolute Radio Frequency Channel Number.
    pub earfcn: u32,
    /// 3GPP E-UTRA operating band number (e.g. `3`, `7`, `40`, `41`).
    pub band: u8,
    /// Physical Cell Identity (`0..=503`).
    pub pci: u16,
    /// Downlink channel bandwidth in PRBs (`6`, `15`, `25`, `50`, `75`, `100`).
    pub bw_prb: u8,
    /// Number of CRS antenna ports decoded from `MIB` (`1`, `2`, or `4`).
    pub num_ant_ports: u8,
    /// System Frame Number (`0..=1023`).
    pub sfn: u16,
    /// Estimated downlink signal-to-noise ratio (dB).
    pub snr_db: f32,
    /// Estimated carrier frequency offset (Hz).
    pub cfo_hz: f32,
    /// Primary PLMN identity from `SIB1`.
    pub plmn: PlmnId,
    /// Tracking Area Code from `SIB1`.
    pub tac: u16,
    /// 28-bit E-UTRAN cell identity from `SIB1`.
    pub cell_id: u32,
    /// Optional `SIB1` TDD subframe assignment (`Some` on TDD bands, `None` on FDD).
    pub tdd_config: Option<TddSib1Config>,
    /// `SIB2` `prach-ConfigIndex` (`0..=63`).
    pub prach_config_index: u8,
    /// `SIB2` `rootSequenceIndex` (`0..=837`).
    pub root_seq_index: u16,
    /// `SIB2` `zeroCorrelationZoneConfig` (`0..=15`).
    pub zero_correlation_zone: u8,
    /// `SIB2` `highSpeedFlag`.
    pub high_speed_flag: bool,
    /// `SIB2` `prach-FreqOffset` (`0..=94`).
    pub prach_freq_offset: u8,
    /// UTF-8 operator display name populated from NAS `EMM Information` or `plmn::lookup_operator`.
    pub operator_name: [u8; MAX_NETWORK_NAME_LEN],
    /// Valid byte length inside `operator_name`.
    pub operator_name_len: u8,
}

impl Default for CellInfo {
    fn default() -> Self {
        Self::new()
    }
}

impl CellInfo {
    /// Creates an empty zero-initialised [`CellInfo`].
    pub const fn new() -> Self {
        Self {
            freq_mhz: 0,
            earfcn: 0,
            band: 0,
            pci: 0,
            bw_prb: 6,
            num_ant_ports: 1,
            sfn: 0,
            snr_db: 0.0,
            cfo_hz: 0.0,
            plmn: PlmnId::new([0, 0, 0], [0, 0, 0], 0),
            tac: 0,
            cell_id: 0,
            tdd_config: None,
            prach_config_index: 0,
            root_seq_index: 0,
            zero_correlation_zone: 0,
            high_speed_flag: false,
            prach_freq_offset: 0,
            operator_name: [0u8; MAX_NETWORK_NAME_LEN],
            operator_name_len: 0,
        }
    }

    /// Overwrites the stored UTF-8 operator display name (truncating safely to `MAX_NETWORK_NAME_LEN`).
    pub fn set_operator_name(&mut self, name: &str) {
        self.operator_name = [0u8; MAX_NETWORK_NAME_LEN];
        let mut len = name.len().min(MAX_NETWORK_NAME_LEN);
        while len > 0 && !name.is_char_boundary(len) {
            len -= 1;
        }
        self.operator_name[..len].copy_from_slice(&name.as_bytes()[..len]);
        self.operator_name_len = len as u8;
    }

    /// Returns the operator display name, preferring the stored name (updated by `EMM Information`)
    /// and falling back to [`lookup_operator`].
    pub fn operator_name(&self) -> Option<&str> {
        let len = (self.operator_name_len as usize).min(MAX_NETWORK_NAME_LEN);
        if len > 0 {
            if let Ok(s) = core::str::from_utf8(&self.operator_name[..len]) {
                if !s.is_empty() {
                    return Some(s);
                }
            }
        }
        lookup_operator(&self.plmn).map(|op| op.name)
    }

    /// Populates broadcast fields from decoded `MIB`, `SIB1`, and `SIB2` payloads.
    pub fn update_from_broadcast(&mut self, mib: &MibInfo, sib1: &Sib1, sib2: &Sib2) {
        self.bw_prb = mib.dl_bw_prb;
        self.num_ant_ports = mib.num_ant_ports;
        self.sfn = mib.sfn;
        self.band = sib1.freq_band_indicator;
        if sib1.plmn_count > 0 {
            self.plmn = sib1.plmn_list[0].plmn;
        }
        self.tac = sib1.tac;
        self.cell_id = sib1.cell_id;
        self.tdd_config = sib1.tdd_config;
        self.prach_config_index = sib2.prach_config_index;
        self.root_seq_index = sib2.root_seq_index;
        self.zero_correlation_zone = sib2.zero_correlation_zone;
        self.high_speed_flag = sib2.high_speed_flag;
        self.prach_freq_offset = sib2.prach_freq_offset;
        if self.operator_name_len == 0 {
            if let Some(op) = lookup_operator(&self.plmn) {
                self.set_operator_name(op.name);
            }
        }
    }

    /// Updates the operator display name from a received NAS `EMM Information` message,
    /// preferring full network name over short network name.
    pub fn update_from_emm_info(&mut self, info: &EmmInformation) {
        if let Some(full) = info.full_name_str() {
            if !full.is_empty() {
                self.set_operator_name(full);
                return;
            }
        }
        if let Some(short) = info.short_name_str() {
            if !short.is_empty() {
                self.set_operator_name(short);
            }
        }
    }
}

/// Expiry events reported by [`ModemTimers::tick`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TimerExpired {
    pub t300: bool,
    pub t301: bool,
    pub t3410: bool,
    pub t3411: bool,
    pub inactivity: bool,
    pub detach: bool,
}

impl TimerExpired {
    /// Returns `true` if any supervision timer expired on this tick.
    #[inline]
    pub const fn any(self) -> bool {
        self.t300 || self.t301 || self.t3410 || self.t3411 || self.inactivity || self.detach
    }
}

/// 3GPP LTE RRC/EMM supervision timers tracked in milliseconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ModemTimers {
    /// Configured `T300` duration (RRC connection establishment, ms).
    pub t300_ms: u32,
    /// Configured `T301` duration (RRC connection re-establishment, ms).
    pub t301_ms: u32,
    /// Configured `T3410` duration (EMM Attach supervision, ms).
    pub t3410_ms: u32,
    /// Configured `T3411` duration (EMM Attach retry backoff, ms).
    pub t3411_ms: u32,
    /// Configured RRC connected inactivity timer (ms; `0` disables inactivity release).
    pub inactivity_ms: u32,
    /// Configured `T3421` detach guard duration (ms).
    pub t3421_ms: u32,
    t300_rem_ms: Option<u32>,
    t301_rem_ms: Option<u32>,
    t3410_rem_ms: Option<u32>,
    t3411_rem_ms: Option<u32>,
    inactivity_rem_ms: Option<u32>,
    detach_rem_ms: Option<u32>,
}

impl Default for ModemTimers {
    fn default() -> Self {
        Self::new()
    }
}

impl ModemTimers {
    /// Constructs timers initialised with standard 3GPP default durations (all stopped).
    pub const fn new() -> Self {
        Self {
            t300_ms: DEFAULT_T300_MS,
            t301_ms: DEFAULT_T301_MS,
            t3410_ms: DEFAULT_T3410_MS,
            t3411_ms: DEFAULT_T3411_MS,
            inactivity_ms: DEFAULT_INACTIVITY_MS,
            t3421_ms: DEFAULT_T3421_MS,
            t300_rem_ms: None,
            t301_rem_ms: None,
            t3410_rem_ms: None,
            t3411_rem_ms: None,
            inactivity_rem_ms: None,
            detach_rem_ms: None,
        }
    }

    /// Updates `T300` and `T301` durations from decoded `SIB2` UE timers.
    pub fn configure_from_sib2(&mut self, sib2: &Sib2) {
        if sib2.t300_ms > 0 {
            self.t300_ms = sib2.t300_ms as u32;
        }
        if sib2.t301_ms > 0 {
            self.t301_ms = sib2.t301_ms as u32;
        }
    }

    #[inline]
    pub fn start_t300(&mut self) {
        self.t300_rem_ms = (self.t300_ms > 0).then_some(self.t300_ms);
    }

    #[inline]
    pub fn stop_t300(&mut self) {
        self.t300_rem_ms = None;
    }

    #[inline]
    pub const fn t300_remaining_ms(&self) -> Option<u32> {
        self.t300_rem_ms
    }

    #[inline]
    pub fn start_t301(&mut self) {
        self.t301_rem_ms = (self.t301_ms > 0).then_some(self.t301_ms);
    }

    #[inline]
    pub fn stop_t301(&mut self) {
        self.t301_rem_ms = None;
    }

    #[inline]
    pub const fn t301_remaining_ms(&self) -> Option<u32> {
        self.t301_rem_ms
    }

    #[inline]
    pub fn start_t3410(&mut self) {
        self.t3410_rem_ms = (self.t3410_ms > 0).then_some(self.t3410_ms);
    }

    #[inline]
    pub fn stop_t3410(&mut self) {
        self.t3410_rem_ms = None;
    }

    #[inline]
    pub const fn t3410_remaining_ms(&self) -> Option<u32> {
        self.t3410_rem_ms
    }

    #[inline]
    pub fn start_t3411(&mut self) {
        self.t3411_rem_ms = (self.t3411_ms > 0).then_some(self.t3411_ms);
    }

    #[inline]
    pub fn stop_t3411(&mut self) {
        self.t3411_rem_ms = None;
    }

    #[inline]
    pub const fn t3411_remaining_ms(&self) -> Option<u32> {
        self.t3411_rem_ms
    }

    #[inline]
    pub fn start_inactivity(&mut self) {
        self.inactivity_rem_ms = (self.inactivity_ms > 0).then_some(self.inactivity_ms);
    }

    #[inline]
    pub fn reset_inactivity(&mut self) {
        if self.inactivity_rem_ms.is_some() {
            self.start_inactivity();
        }
    }

    #[inline]
    pub fn stop_inactivity(&mut self) {
        self.inactivity_rem_ms = None;
    }

    #[inline]
    pub const fn inactivity_remaining_ms(&self) -> Option<u32> {
        self.inactivity_rem_ms
    }

    #[inline]
    pub fn start_detach(&mut self) {
        self.detach_rem_ms = (self.t3421_ms > 0).then_some(self.t3421_ms);
    }

    #[inline]
    pub fn stop_detach(&mut self) {
        self.detach_rem_ms = None;
    }

    #[inline]
    pub const fn detach_remaining_ms(&self) -> Option<u32> {
        self.detach_rem_ms
    }

    /// Stops all currently running supervision timers.
    pub fn stop_all(&mut self) {
        self.t300_rem_ms = None;
        self.t301_rem_ms = None;
        self.t3410_rem_ms = None;
        self.t3411_rem_ms = None;
        self.inactivity_rem_ms = None;
        self.detach_rem_ms = None;
    }

    /// Advances all running timers by `elapsed_ms` milliseconds and reports every timer that expired.
    pub fn tick(&mut self, elapsed_ms: u32) -> TimerExpired {
        fn step(rem: &mut Option<u32>, dt: u32) -> bool {
            if let Some(r) = *rem {
                if dt >= r {
                    *rem = None;
                    return true;
                }
                *rem = Some(r - dt);
            }
            false
        }
        TimerExpired {
            t300: step(&mut self.t300_rem_ms, elapsed_ms),
            t301: step(&mut self.t301_rem_ms, elapsed_ms),
            t3410: step(&mut self.t3410_rem_ms, elapsed_ms),
            t3411: step(&mut self.t3411_rem_ms, elapsed_ms),
            inactivity: step(&mut self.inactivity_rem_ms, elapsed_ms),
            detach: step(&mut self.detach_rem_ms, elapsed_ms),
        }
    }
}

/// Cumulative operational counters tracked by [`LteModem`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ModemStats {
    pub prach_attempts: u32,
    pub rar_received: u32,
    pub rrc_setups: u32,
    pub nas_auth_ok: u32,
    pub nas_auth_sync_retries: u32,
    pub dl_mac_pdus: u32,
    pub ul_mac_pdus: u32,
    pub dl_ip_packets: u32,
    pub ul_ip_packets: u32,
    pub bsr_sent: u32,
    pub sr_triggered: u32,
    pub rlf_count: u32,
    pub detach_count: u32,
}

impl ModemStats {
    pub const fn new() -> Self {
        Self {
            prach_attempts: 0,
            rar_received: 0,
            rrc_setups: 0,
            nas_auth_ok: 0,
            nas_auth_sync_retries: 0,
            dl_mac_pdus: 0,
            ul_mac_pdus: 0,
            dl_ip_packets: 0,
            ul_ip_packets: 0,
            bsr_sent: 0,
            sr_triggered: 0,
            rlf_count: 0,
            detach_count: 0,
        }
    }
}

/// Prepared PRACH preamble parameters returned by [`LteModem::start_random_access`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PrachRequest {
    /// Selected Random Access Preamble ID (`0..=63`).
    pub preamble_id: u8,
    /// Preamble format derived from `SIB2` `prach-ConfigIndex` and duplex mode.
    pub format: PrachFormat,
    /// Full physical PRACH configuration ready for synthesis or correlation.
    pub config: PrachConfig,
    /// Resolved physical Zadoff-Chu root sequence `u`.
    pub root_u: u16,
    /// Resolved cyclic shift `C_v`.
    pub cyclic_shift_c_v: u16,
    /// 1-based PRACH attempt count.
    pub attempt: u32,
    /// Monotonic timestamp (ms) when the attempt started.
    pub started_ms: u64,
}

/// Caller-provided working buffers for zero-heap PRACH baseband synthesis (`tx-lab` only).
#[cfg(feature = "tx-lab")]
pub struct PrachTxScratch<'a> {
    pub zc_fd: &'a mut [Complex32],
    pub fft_work: &'a mut [Complex32],
    pub dft_work: &'a mut [Complex32],
    pub sym_out: &'a mut [Complex32],
    pub bb_samples: &'a mut [Complex32],
}

/// Maps 3GPP TS 36.211 Tables 5.7.1-2 (FDD) / 5.7.1-4 (TDD) `prach-ConfigIndex` to [`PrachFormat`].
pub const fn prach_format_for_config_index(prach_config_index: u8, is_tdd: bool) -> PrachFormat {
    if is_tdd {
        match prach_config_index {
            0..=19 => PrachFormat::Format0,
            20..=29 => PrachFormat::Format1,
            30..=39 => PrachFormat::Format2,
            40..=47 => PrachFormat::Format3,
            48..=57 => PrachFormat::Format4,
            _ => PrachFormat::Format0,
        }
    } else {
        match prach_config_index {
            0..=15 => PrachFormat::Format0,
            16..=31 => PrachFormat::Format1,
            32..=47 => PrachFormat::Format2,
            _ => PrachFormat::Format3,
        }
    }
}

/// Converts a decoded `PDCCH` `DCI 0` grant into a [`UlGrant`] for [`UlHarqScheduler`].
pub const fn dci0_to_ul_grant(dci: &Dci0Grant) -> UlGrant {
    // Per 3GPP TS 36.213 Table 8.6.1-1, MCS 29..=31 signal explicit RV 1/2/3 on retransmission.
    let rv_idx = match dci.mcs {
        29 => Some(1),
        30 => Some(2),
        31 => Some(3),
        _ => None,
    };
    UlGrant {
        prb_start: dci.prb_start,
        prb_len: dci.prb_len,
        mcs: dci.mcs,
        ndi: dci.ndi,
        rv_idx,
        is_rar: false,
        tpc: dci.tpc & 0x03,
        ul_index: dci.ul_index & 0x03,
    }
}

struct CountingIpSink<'a, I: IpSink> {
    inner: &'a mut I,
    dl_count: u32,
    ul_count: u32,
    ul_bytes: u32,
}

impl<I: IpSink> IpSink for CountingIpSink<'_, I> {
    fn on_dl_ipv4(&mut self, packet: &[u8]) -> LteResult<()> {
        self.inner.on_dl_ipv4(packet)?;
        self.dl_count = self.dl_count.saturating_add(1);
        Ok(())
    }

    fn poll_ul_ipv4(&mut self, out: &mut [u8]) -> LteResult<Option<usize>> {
        let res = self.inner.poll_ul_ipv4(out)?;
        if let Some(n) = res {
            self.ul_count = self.ul_count.saturating_add(1);
            self.ul_bytes = self.ul_bytes.saturating_add(n as u32);
        }
        Ok(res)
    }
}

struct CountingUsim<'a, U: UsimAuth> {
    inner: &'a mut U,
    auth_ok: u32,
    auth_sync: u32,
}

impl<U: UsimAuth> UsimAuth for CountingUsim<'_, U> {
    fn imsi(&self) -> &[u8] {
        self.inner.imsi()
    }

    fn authenticate(&mut self, rand: &[u8; 16], autn: &[u8; 16]) -> LteResult<AuthOutcome> {
        let out = self.inner.authenticate(rand, autn)?;
        match out {
            AuthOutcome::Success { .. } => self.auth_ok = self.auth_ok.saturating_add(1),
            AuthOutcome::SyncFailure { .. } => self.auth_sync = self.auth_sync.saturating_add(1),
        }
        Ok(out)
    }
}

/// Zero-heap production LTE Release 8/9 UE modem engine.
pub struct LteModem {
    state: LteModemState,
    ue: LteUe,
    harq: Option<UlHarqScheduler>,
    power_ctrl: UlPowerControl,
    cell: Option<CellInfo>,
    timers: ModemTimers,
    stats: ModemStats,
    pending_sr: bool,
    pending_bsr_bytes: u32,
    last_tick_ms: Option<u64>,
    last_preamble_id: Option<u8>,
    last_ul_grant: Option<ScheduledUlTx>,
    last_dci0: Option<Dci0Grant>,
    max_drb_pdu_bytes: usize,
}

impl LteModem {
    /// Default 3GPP TS 36.213 Class 3 PUSCH power control settings.
    pub const DEFAULT_POWER_CONTROL: UlPowerControl = UlPowerControl {
        p_cmax_dbm: 23.0,
        p0_pusch_dbm: -85.0,
        alpha: 0.8,
        f_tpc_db: 0.0,
        accumulation_enabled: true,
    };

    /// Constructs an [`LteModem`] on the stack.
    ///
    /// On ESP32-S3 targets, prefer [`Self::init_in_place`] into PSRAM to avoid placing ~20 KiB
    /// of RLC AM buffers on the FreeRTOS task stack.
    pub const fn new(config: UeConfig) -> Self {
        Self {
            state: LteModemState::Idle,
            ue: LteUe::new(config),
            harq: None,
            power_ctrl: Self::DEFAULT_POWER_CONTROL,
            cell: None,
            timers: ModemTimers::new(),
            stats: ModemStats::new(),
            pending_sr: false,
            pending_bsr_bytes: 0,
            last_tick_ms: None,
            last_preamble_id: None,
            last_ul_grant: None,
            last_dci0: None,
            max_drb_pdu_bytes: DEFAULT_DRB_PDU_BYTES,
        }
    }

    /// Initialises an [`LteModem`] directly in caller-allocated memory (e.g. ESP32-S3 PSRAM)
    /// without constructing ~20 KiB of RLC AM buffers on the stack.
    ///
    /// # Safety
    /// `dst` must be non-null, properly aligned for `Self`, and valid for writes of
    /// `core::mem::size_of::<Self>()` bytes.
    pub unsafe fn init_in_place(dst: *mut Self, config: UeConfig) {
        core::ptr::write_bytes(dst, 0, 1);
        core::ptr::write(core::ptr::addr_of_mut!((*dst).state), LteModemState::Idle);
        LteUe::init_in_place(core::ptr::addr_of_mut!((*dst).ue), config);
        core::ptr::write(core::ptr::addr_of_mut!((*dst).harq), None);
        core::ptr::write(
            core::ptr::addr_of_mut!((*dst).power_ctrl),
            Self::DEFAULT_POWER_CONTROL,
        );
        core::ptr::write(core::ptr::addr_of_mut!((*dst).cell), None);
        core::ptr::write(core::ptr::addr_of_mut!((*dst).timers), ModemTimers::new());
        core::ptr::write(core::ptr::addr_of_mut!((*dst).stats), ModemStats::new());
        core::ptr::write(core::ptr::addr_of_mut!((*dst).pending_sr), false);
        core::ptr::write(core::ptr::addr_of_mut!((*dst).pending_bsr_bytes), 0);
        core::ptr::write(core::ptr::addr_of_mut!((*dst).last_tick_ms), None);
        core::ptr::write(core::ptr::addr_of_mut!((*dst).last_preamble_id), None);
        core::ptr::write(core::ptr::addr_of_mut!((*dst).last_ul_grant), None);
        core::ptr::write(core::ptr::addr_of_mut!((*dst).last_dci0), None);
        core::ptr::write(
            core::ptr::addr_of_mut!((*dst).max_drb_pdu_bytes),
            DEFAULT_DRB_PDU_BYTES,
        );
    }

    /// Returns the current [`LteModemState`].
    #[inline]
    pub const fn state(&self) -> LteModemState {
        self.state
    }

    /// Returns the active default EPS [`BearerInfo`] when attached.
    #[inline]
    pub const fn bearer(&self) -> Option<BearerInfo> {
        self.state.bearer()
    }

    /// Returns metadata for the currently selected serving cell, if any.
    #[inline]
    pub const fn cell(&self) -> Option<&CellInfo> {
        self.cell.as_ref()
    }

    /// Returns cumulative modem statistics.
    #[inline]
    pub const fn stats(&self) -> &ModemStats {
        &self.stats
    }

    /// Returns the supervision timer bank.
    #[inline]
    pub const fn timers(&self) -> &ModemTimers {
        &self.timers
    }

    /// Returns a mutable reference to the supervision timer bank.
    #[inline]
    pub fn timers_mut(&mut self) -> &mut ModemTimers {
        &mut self.timers
    }

    /// Returns the active uplink HARQ / Timing Advance scheduler, if initialised for the cell band.
    #[inline]
    pub const fn harq(&self) -> Option<&UlHarqScheduler> {
        self.harq.as_ref()
    }

    /// Returns a mutable reference to the uplink HARQ / Timing Advance scheduler.
    #[inline]
    pub fn harq_mut(&mut self) -> Option<&mut UlHarqScheduler> {
        self.harq.as_mut()
    }

    /// Returns the PUSCH uplink power controller.
    #[inline]
    pub const fn power_control(&self) -> &UlPowerControl {
        &self.power_ctrl
    }

    /// Returns a mutable reference to the PUSCH uplink power controller.
    #[inline]
    pub fn power_control_mut(&mut self) -> &mut UlPowerControl {
        &mut self.power_ctrl
    }

    /// Returns a read-only handle to the inner [`LteUe`] protocol state machine.
    #[inline]
    pub const fn ue(&self) -> &LteUe {
        &self.ue
    }

    /// Returns `true` when an uplink Scheduling Request (`SR`) is pending.
    #[inline]
    pub const fn pending_sr(&self) -> bool {
        self.pending_sr
    }

    /// Returns estimated uplink bytes currently queued for Buffer Status Reporting (`BSR`).
    #[inline]
    pub const fn pending_bsr_bytes(&self) -> u32 {
        self.pending_bsr_bytes
    }

    /// Returns the most recently scheduled uplink transmission from [`UlHarqScheduler`].
    #[inline]
    pub const fn last_scheduled_ul_tx(&self) -> Option<ScheduledUlTx> {
        self.last_ul_grant
    }

    /// Returns the most recently accepted `DCI 0` uplink grant.
    #[inline]
    pub const fn last_dci0_grant(&self) -> Option<Dci0Grant> {
        self.last_dci0
    }

    /// Configures the maximum DRB1 RLC AM PDU byte size used by [`Self::poll_ul_mac_pdu`].
    pub fn set_max_drb_pdu_bytes(&mut self, max_bytes: usize) -> LteResult<()> {
        if !(8..=258).contains(&max_bytes) {
            return Err(LteError::InvalidArg);
        }
        self.max_drb_pdu_bytes = max_bytes;
        Ok(())
    }

    /// Transitions `Idle -> Scanning` prior to RF cell search.
    pub fn start_scan(&mut self) -> LteResult<()> {
        if !matches!(self.state, LteModemState::Idle | LteModemState::Scanning) {
            return Err(LteError::InvalidState);
        }
        self.state = LteModemState::Scanning;
        Ok(())
    }

    /// Explicitly zeroises all derived NAS and AS cryptographic keys.
    pub fn zeroize_keys(&mut self) {
        self.ue.zeroize_keys();
    }

    /// Resets the modem back to [`LteModemState::Idle`], clearing keys, bearers, timers, and UL state.
    pub fn reset_to_idle(&mut self) {
        self.ue.reset_to_idle();
        self.timers.stop_all();
        self.harq = None;
        self.cell = None;
        self.power_ctrl.reset_tpc();
        self.pending_sr = false;
        self.pending_bsr_bytes = 0;
        self.last_preamble_id = None;
        self.last_ul_grant = None;
        self.last_dci0 = None;
        self.state = LteModemState::Idle;
    }

    /// Returns the best available operator display name.
    ///
    /// Prefers live NAS `EMM Information` (full network name, then short network name) and falls
    /// back to the static PLMN directory ([`lookup_operator`]).
    pub fn operator_name(&self) -> Option<&str> {
        if let Some(info) = self.ue.emm_info() {
            if let Some(full) = info.full_name_str() {
                if !full.is_empty() {
                    return Some(full);
                }
            }
            if let Some(short) = info.short_name_str() {
                if !short.is_empty() {
                    return Some(short);
                }
            }
        }
        if let Some(cell) = self.cell.as_ref() {
            if let Some(name) = cell.operator_name() {
                return Some(name);
            }
        }
        self.ue
            .sib1()
            .filter(|s| s.plmn_count > 0)
            .and_then(|s| lookup_operator(&s.plmn_list[0].plmn))
            .map(|op| op.name)
    }

    /// Decodes `SIB1` and `SIB2` UPER broadcasts, initialises [`UlHarqScheduler`] from `SIB1`
    /// `tdd_config` and band duplex mode, and transitions `Idle` / `Scanning -> CellSelected`.
    pub fn select_cell_from_broadcast(
        &mut self,
        mut cell: CellInfo,
        mib: MibInfo,
        sib1_uper: &[u8],
        sib2_uper: &[u8],
    ) -> LteResult<()> {
        if !matches!(self.state, LteModemState::Idle | LteModemState::Scanning) {
            return Err(LteError::InvalidState);
        }
        self.ue.select_cell(mib, sib1_uper, sib2_uper)?;
        let sib1 = *self.ue.sib1().ok_or(LteError::InvalidState)?;
        let sib2 = *self.ue.sib2().ok_or(LteError::InvalidState)?;

        cell.update_from_broadcast(&mib, &sib1, &sib2);
        self.timers.configure_from_sib2(&sib2);
        self.harq = build_harq_scheduler(&cell, &sib1, &sib2);
        self.cell = Some(cell);
        self.pending_sr = false;
        self.pending_bsr_bytes = 0;
        self.last_preamble_id = None;
        self.last_ul_grant = None;
        self.last_dci0 = None;
        self.power_ctrl.reset_tpc();
        self.state = LteModemState::CellSelected;
        Ok(())
    }

    /// Prepares a PRACH Random Access preamble from `SIB2` parameters and transitions
    /// `CellSelected -> RandomAccess` (also permits preamble retries while in `RandomAccess`).
    pub fn start_random_access(
        &mut self,
        preamble_id: u8,
        now_ms: u64,
    ) -> LteResult<PrachRequest> {
        if !matches!(
            self.state,
            LteModemState::CellSelected | LteModemState::RandomAccess
        ) {
            return Err(LteError::InvalidState);
        }
        if preamble_id >= PRACH_NUM_PREAMBLES {
            return Err(LteError::InvalidArg);
        }
        let cell = self.cell.as_ref().ok_or(LteError::InvalidState)?;
        let sib2 = self.ue.sib2().ok_or(LteError::InvalidState)?;

        let is_tdd = cell.tdd_config.is_some();
        let format = prach_format_for_config_index(sib2.prach_config_index, is_tdd);
        let n_rb_ul = (if sib2.ul_bw_prb >= 6 {
            sib2.ul_bw_prb
        } else {
            cell.bw_prb
        })
        .max(6) as usize;
        let n_prb_ra = (sib2.prach_freq_offset as usize).min(n_rb_ul.saturating_sub(6));
        let freq_offset_bins = prach_freq_offset_bins(format, n_prb_ra, n_rb_ul)?;

        let high_speed_flag = sib2.high_speed_flag && format != PrachFormat::Format4;
        let zcz_config = if format == PrachFormat::Format4 {
            sib2.zero_correlation_zone.min(6)
        } else if high_speed_flag {
            sib2.zero_correlation_zone.min(14)
        } else {
            sib2.zero_correlation_zone.min(15)
        };

        let config = PrachConfig {
            format,
            root: PrachRootSpec::Logical(sib2.root_seq_index),
            zcz_config,
            high_speed_flag,
            freq_offset_bins,
        };
        let (root_u, cyclic_shift_c_v) = config.resolve_preamble(preamble_id)?;

        self.stats.prach_attempts = self.stats.prach_attempts.saturating_add(1);
        self.last_preamble_id = Some(preamble_id);
        self.last_tick_ms = Some(now_ms);
        self.timers.stop_t3411();
        self.timers.start_t300();
        self.state = LteModemState::RandomAccess;

        Ok(PrachRequest {
            preamble_id,
            format,
            config,
            root_u,
            cyclic_shift_c_v,
            attempt: self.stats.prach_attempts,
            started_ms: now_ms,
        })
    }

    /// Synthesises a `1.92 MS/s` PRACH preamble from `req` and scales it into signed 10-bit DAC
    /// IQ pairs (`-511..=511`). Strictly gated behind `feature = "tx-lab"` and [`TxPermitToken`].
    #[cfg(feature = "tx-lab")]
    pub fn synthesize_prach_iq(
        &self,
        req: &PrachRequest,
        scale: f32,
        scratch: &mut PrachTxScratch<'_>,
        out_dac10: &mut [[i16; 2]],
        permit: &TxPermitToken,
    ) -> LteResult<usize> {
        let n = synthesize_prach_tx(
            &req.config,
            req.preamble_id,
            scratch.zc_fd,
            scratch.fft_work,
            scratch.dft_work,
            scratch.sym_out,
            scratch.bb_samples,
            permit,
        )?;
        if out_dac10.len() < n {
            return Err(LteError::BufferTooSmall);
        }
        Ok(scale_and_clip_to_dac10(
            &scratch.bb_samples[..n],
            out_dac10,
            scale,
        ))
    }

    /// Processes a matched Random Access Response (`RAR`), applies its 11-bit Timing Advance to
    /// [`UlHarqScheduler`], schedules the optional `Msg3` grant, transitions
    /// `RandomAccess -> RrcConnecting`, and encodes the `Msg3` `RRCConnectionRequest` MAC PDU.
    pub fn on_rar(
        &mut self,
        rar: MacRar,
        ul_grant: Option<UlGrant>,
        rx_abs_sf: u32,
        out_msg3: &mut [u8],
    ) -> LteResult<usize> {
        if self.state != LteModemState::RandomAccess {
            return Err(LteError::InvalidState);
        }
        if let Some(expected) = self.last_preamble_id {
            if rar.rapid != expected {
                return Err(LteError::NotFound);
            }
        }
        let mut rar_pdu = [0u8; MacRar::SINGLE_LEN];
        rar.encode_single(&mut rar_pdu)?;

        // Validate and apply TA / RAR grant before mutating LteUe state.
        if let Some(harq) = self.harq.as_mut() {
            let rx_sfn = ((rx_abs_sf / 10) % 1024) as u16;
            let rx_sf = (rx_abs_sf % 10) as u8;
            if let Some(grant) = ul_grant {
                let scheduled =
                    harq.schedule_rar_grant(rx_sfn, rx_sf, rar.timing_advance, grant)?;
                self.last_ul_grant = Some(scheduled);
            } else {
                harq.apply_rar_ta(rar.timing_advance)?;
            }
        }

        let msg3_len = self.ue.build_rrc_connection_request(out_msg3)?;
        self.ue.on_rar(&rar_pdu, Some(rar.rapid))?;

        self.stats.rar_received = self.stats.rar_received.saturating_add(1);
        self.stats.ul_mac_pdus = self.stats.ul_mac_pdus.saturating_add(1);
        self.timers.start_t300();
        self.state = LteModemState::RrcConnecting;
        Ok(msg3_len)
    }

    /// Processes an incoming downlink MAC DL-SCH PDU through [`LteUe`], applies any MAC Timing
    /// Advance Command CE to [`UlHarqScheduler`], updates operator name on `EMM Information`,
    /// updates [`ModemStats`], and advances [`LteModemState`].
    pub fn on_dl_mac_pdu<U: UsimAuth, N: NasSecurity, P: PdcpSecurity, I: IpSink>(
        &mut self,
        dl_mac: &[u8],
        usim: &mut U,
        nas_sec: &N,
        pdcp_sec: &P,
        ip_sink: &mut I,
    ) -> LteResult<()> {
        let prev_ue_state = self.ue.state();
        let prev_emm = self.ue.emm_info().copied();

        let mut counting_usim = CountingUsim {
            inner: usim,
            auth_ok: 0,
            auth_sync: 0,
        };
        let mut counting_sink = CountingIpSink {
            inner: ip_sink,
            dl_count: 0,
            ul_count: 0,
            ul_bytes: 0,
        };

        self.ue.on_dl_mac_pdu(
            dl_mac,
            pdcp_sec,
            nas_sec,
            &mut counting_usim,
            &mut counting_sink,
        )?;

        self.stats.dl_mac_pdus = self.stats.dl_mac_pdus.saturating_add(1);
        self.stats.dl_ip_packets = self
            .stats
            .dl_ip_packets
            .saturating_add(counting_sink.dl_count);
        self.stats.nas_auth_ok = self.stats.nas_auth_ok.saturating_add(counting_usim.auth_ok);
        self.stats.nas_auth_sync_retries = self
            .stats
            .nas_auth_sync_retries
            .saturating_add(counting_usim.auth_sync);

        // Apply any 6-bit MAC Timing Advance Command CE present in the DL MAC PDU.
        if let Some(harq) = self.harq.as_mut() {
            let empty = MacSduSlice {
                lcid: 0,
                payload: &[],
            };
            let mut items = [empty; MAX_MAC_SDUS];
            if let Ok(count) = mac_demux_pdu(MacDirection::DlSch, dl_mac, &mut items) {
                for item in items.iter().take(count) {
                    if item.lcid == LCID_DL_TA_CMD {
                        if let Some(&b) = item.payload.first() {
                            let _ = harq.apply_ta_command(b & 0x3F);
                        }
                    }
                }
            }
        }

        // Propagate live EMM Information operator names into CellInfo.
        if let Some(info) = self.ue.emm_info().copied() {
            if prev_emm != Some(info) {
                if let Some(cell) = self.cell.as_mut() {
                    cell.update_from_emm_info(&info);
                }
            }
        }

        let new_ue_state = self.ue.state();
        match (prev_ue_state, new_ue_state) {
            (UeState::RrcConnecting, UeState::RrcConnected) => {
                self.stats.rrc_setups = self.stats.rrc_setups.saturating_add(1);
                self.timers.stop_t300();
                self.timers.start_t3410();
                self.pending_sr = true;
            }
            (UeState::RrcConnected, UeState::NasAuthenticating)
            | (UeState::NasAuthenticating, UeState::NasAuthenticating)
            | (UeState::NasAuthenticating, UeState::NasSecured) => {
                self.pending_sr = true;
            }
            (UeState::NasSecured, UeState::Attached(_)) => {
                self.timers.stop_t3410();
                self.timers.stop_t3411();
                self.timers.start_inactivity();
                self.pending_sr = true;
            }
            (UeState::Attached(_), UeState::Attached(_)) => {
                self.timers.reset_inactivity();
            }
            (_, UeState::Idle) => {
                self.timers.stop_all();
                self.pending_sr = false;
                self.pending_bsr_bytes = 0;
                self.last_preamble_id = None;
                self.last_ul_grant = None;
                self.last_dci0 = None;
                self.power_ctrl.reset_tpc();
            }
            _ => {}
        }

        if self.state == LteModemState::Detaching && new_ue_state != UeState::Idle {
            // Stay in Detaching until DetachAccept / RRCConnectionRelease returns UE to Idle.
            return Ok(());
        }

        self.state = match new_ue_state {
            UeState::Idle => LteModemState::Idle,
            UeState::CellSelected => LteModemState::CellSelected,
            UeState::RrcConnecting => LteModemState::RrcConnecting,
            UeState::RrcConnected => LteModemState::RrcConnected,
            UeState::NasAuthenticating => LteModemState::NasAuthenticating,
            UeState::NasSecured => LteModemState::NasSecured,
            UeState::Attached(b) => LteModemState::Attached(b),
        };
        Ok(())
    }

    /// Drains the next pending uplink MAC UL-SCH PDU (`SRB1` control/signalling or `DRB1` user
    /// data from `ip_sink`), updating SR/BSR telemetry and appending a 3GPP Short BSR MAC CE
    /// whenever uplink data is newly queued or remains buffered.
    pub fn poll_ul_mac_pdu<N: NasSecurity, P: PdcpSecurity, I: IpSink>(
        &mut self,
        _nas_sec: &N,
        pdcp_sec: &P,
        ip_sink: &mut I,
        out_mac: &mut [u8],
    ) -> LteResult<Option<usize>> {
        let mut counting_sink = CountingIpSink {
            inner: ip_sink,
            dl_count: 0,
            ul_count: 0,
            ul_bytes: 0,
        };

        let Some(mut len) = self.ue.poll_ul_mac_pdu(
            pdcp_sec,
            &mut counting_sink,
            out_mac,
            self.max_drb_pdu_bytes,
        )?
        else {
            self.pending_sr = false;
            self.pending_bsr_bytes = 0;
            return Ok(None);
        };

        self.stats.ul_mac_pdus = self.stats.ul_mac_pdus.saturating_add(1);
        self.stats.ul_ip_packets = self
            .stats
            .ul_ip_packets
            .saturating_add(counting_sink.ul_count);

        if matches!(self.state, LteModemState::Attached(_)) {
            self.timers.reset_inactivity();
        }

        // Update Scheduling Request and Buffer Status Report state.
        let new_ul_ip = counting_sink.ul_count > 0;
        if new_ul_ip {
            self.pending_bsr_bytes = self
                .pending_bsr_bytes
                .saturating_add(counting_sink.ul_bytes);
            self.pending_sr = true;
        }
        if self.pending_sr {
            self.stats.sr_triggered = self.stats.sr_triggered.saturating_add(1);
            self.pending_sr = false;
        }

        let carried_bytes = len.saturating_sub(3) as u32;
        self.pending_bsr_bytes = self.pending_bsr_bytes.saturating_sub(carried_bytes);
        if self.pending_bsr_bytes > 0 {
            self.pending_sr = true;
        }

        // Multiplex a 3GPP Short BSR MAC CE (LCID 29) when new UL IP data arrived or bytes remain.
        if (new_ul_ip || self.pending_bsr_bytes > 0) && len + 2 <= out_mac.len() && len <= 320 {
            let mut orig = [0u8; 320];
            orig[..len].copy_from_slice(&out_mac[..len]);
            let empty = MacSduSlice {
                lcid: 0,
                payload: &[],
            };
            let mut items = [empty; MAX_MAC_SDUS];
            if let Ok(1) = mac_demux_pdu(MacDirection::UlSch, &orig[..len], &mut items) {
                let bsr_byte = [MacShortBsr {
                    lcg_id: 1,
                    buffer_size: bsr_index_for_bytes(self.pending_bsr_bytes),
                }
                .to_byte()];
                let muxed = [
                    MacSduSlice {
                        lcid: LCID_UL_SHORT_BSR,
                        payload: &bsr_byte,
                    },
                    items[0],
                ];
                if let Ok(new_len) = mac_mux_pdu(MacDirection::UlSch, &muxed, 0, out_mac) {
                    len = new_len;
                    self.stats.bsr_sent = self.stats.bsr_sent.saturating_add(1);
                }
            }
        }

        Ok(Some(len))
    }

    /// Modulates an encoded uplink transport block onto a `1.0 ms` PUSCH SC-FDMA subframe and
    /// scales it into signed 10-bit DAC IQ pairs (`-511..=511`).
    ///
    /// Strictly gated behind `feature = "tx-lab"` and [`TxPermitToken`].
    #[cfg(feature = "tx-lab")]
    #[allow(clippy::too_many_arguments)]
    pub fn modulate_ul_subframe(
        &self,
        sched: &ScheduledUlTx,
        tb_bytes: &[u8],
        n_fft: usize,
        cp: CyclicPrefix,
        scale: f32,
        scratch: &mut PuschTxScratch<'_>,
        bb_samples: &mut [Complex32],
        out_dac10: &mut [[i16; 2]],
        permit: &TxPermitToken,
    ) -> LteResult<usize> {
        let cell = self.cell.as_ref().ok_or(LteError::InvalidState)?;
        let n_rb_ul = self
            .ue
            .sib2()
            .map(|s| {
                if s.ul_bw_prb >= 6 {
                    s.ul_bw_prb
                } else {
                    cell.bw_prb
                }
            })
            .unwrap_or(cell.bw_prb)
            .max(6) as usize;
        let (modulation, i_tbs) =
            mcs_to_mod_itbs_ul(sched.grant.mcs).ok_or(LteError::InvalidArg)?;
        let tbs_bits =
            lookup_tbs_bits(i_tbs, sched.grant.prb_len as usize).ok_or(LteError::InvalidArg)?;
        let tb_bit_len = tb_bytes.len().checked_mul(8).ok_or(LteError::InvalidArg)?;
        if tb_bit_len == 0 || tb_bit_len > tbs_bits {
            return Err(LteError::InvalidArg);
        }

        let n_dmrs_2 = self.last_dci0.map_or(0, |d| d.n_dmrs_2 & 0x07);
        let cfg = PuschConfig {
            n_id_cell: cell.pci,
            n_rnti: self.ue.rrc_config().c_rnti,
            subframe_idx: sched.subframe,
            n_rb_ul,
            prb_start: sched.grant.prb_start as usize,
            prb_len: sched.grant.prb_len as usize,
            n_fft,
            cp,
            modulation,
            rv_idx: sched.rv_idx & 0x03,
            tb_bit_len,
            n_dmrs_1: 0,
            n_dmrs_2,
            delta_ss: 0,
            group_hopping: false,
            seq_hopping: false,
        };
        let n = pusch_tx_subframe(&cfg, tb_bytes, scratch, bb_samples, permit)?;
        if out_dac10.len() < n {
            return Err(LteError::BufferTooSmall);
        }
        Ok(scale_and_clip_to_dac10(
            &bb_samples[..n],
            out_dac10,
            scale,
        ))
    }

    /// Accepts a decoded `PDCCH` `DCI 0` uplink grant received at absolute subframe `rx_abs_sf`,
    /// updates closed-loop TPC power control, and schedules the uplink HARQ transmission.
    pub fn on_dci0_ul_grant(&mut self, grant: Dci0Grant, rx_abs_sf: u32) -> LteResult<()> {
        if matches!(
            self.state,
            LteModemState::Idle | LteModemState::Scanning | LteModemState::CellSelected
        ) {
            return Err(LteError::InvalidState);
        }
        let ue_rnti = self.ue.rrc_config().c_rnti;
        if ue_rnti != 0 && grant.rnti != ue_rnti {
            return Err(LteError::NotFound);
        }
        let ul_grant = dci0_to_ul_grant(&grant);
        if let Some(harq) = self.harq.as_mut() {
            let rx_sfn = ((rx_abs_sf / 10) % 1024) as u16;
            let rx_sf = (rx_abs_sf % 10) as u8;
            let scheduled = harq.on_ul_grant(rx_sfn, rx_sf, ul_grant)?;
            self.last_ul_grant = Some(scheduled);
        }
        self.power_ctrl.apply_tpc(ul_grant.tpc);
        self.last_dci0 = Some(grant);
        Ok(())
    }

    /// Consumes a scheduled uplink transmission due at absolute subframe `abs_sf` from
    /// [`UlHarqScheduler`].
    pub fn poll_scheduled_ul_tx(&mut self, abs_sf: u32) -> Option<ScheduledUlTx> {
        let sfn = ((abs_sf / 10) % 1024) as u16;
        let sf = (abs_sf % 10) as u8;
        self.harq.as_mut().and_then(|h| h.poll_tx(sfn, sf))
    }

    /// Feeds a `PHICH` `ACK` (`true`) or `NACK` (`false`) received at `rx_abs_sf` into
    /// [`UlHarqScheduler`], returning a scheduled synchronous retransmission on `NACK`.
    pub fn on_phich(&mut self, rx_abs_sf: u32, ack: bool) -> LteResult<Option<ScheduledUlTx>> {
        let Some(harq) = self.harq.as_mut() else {
            return Ok(None);
        };
        let sfn = ((rx_abs_sf / 10) % 1024) as u16;
        let sf = (rx_abs_sf % 10) as u8;
        let retx = harq.on_phich(sfn, sf, ack)?;
        if let Some(s) = retx {
            self.last_ul_grant = Some(s);
        }
        Ok(retx)
    }

    /// Queues a security-protected NAS `Detach Request` on `SRB1` and transitions to
    /// [`LteModemState::Detaching`].
    ///
    /// Complete cleanup to [`LteModemState::Idle`] (including key zeroisation) occurs upon
    /// receiving `Detach Accept` via [`Self::on_dl_mac_pdu`] or on detach timer expiry via
    /// [`Self::tick`].
    pub fn initiate_detach<N: NasSecurity, P: PdcpSecurity>(
        &mut self,
        switch_off: bool,
        nas_sec: &N,
        pdcp_sec: &P,
    ) -> LteResult<()> {
        if !matches!(self.state, LteModemState::Attached(_)) {
            return Err(LteError::InvalidState);
        }
        self.ue.initiate_detach(switch_off, pdcp_sec, nas_sec)?;
        self.stats.detach_count = self.stats.detach_count.saturating_add(1);
        self.timers.stop_inactivity();
        self.timers.start_detach();
        self.pending_sr = true;
        self.state = LteModemState::Detaching;
        Ok(())
    }

    /// Advances 3GPP supervision timers to monotonic timestamp `now_ms`, enforcing `T300`,
    /// `T301`, `T3410`, detach, and inactivity timeouts with clean RLF recovery.
    pub fn tick(&mut self, now_ms: u64) {
        let elapsed_ms = match self.last_tick_ms {
            None => {
                self.last_tick_ms = Some(now_ms);
                return;
            }
            Some(prev) => {
                self.last_tick_ms = Some(now_ms);
                now_ms.saturating_sub(prev).min(u32::MAX as u64) as u32
            }
        };
        if elapsed_ms == 0 {
            return;
        }
        let expired = self.timers.tick(elapsed_ms);
        if !expired.any() {
            return;
        }

        if expired.t300
            && matches!(
                self.state,
                LteModemState::RandomAccess | LteModemState::RrcConnecting
            )
        {
            self.stats.rlf_count = self.stats.rlf_count.saturating_add(1);
            self.timers.stop_all();
            self.recover_to_cell_selected();
            self.timers.start_t3411();
            return;
        }

        if expired.t3410
            && matches!(
                self.state,
                LteModemState::RrcConnected
                    | LteModemState::NasAuthenticating
                    | LteModemState::NasSecured
            )
        {
            self.stats.rlf_count = self.stats.rlf_count.saturating_add(1);
            self.timers.stop_all();
            self.recover_to_cell_selected();
            self.timers.start_t3411();
            return;
        }

        if expired.t301 {
            self.stats.rlf_count = self.stats.rlf_count.saturating_add(1);
            self.reset_to_idle();
            return;
        }

        if expired.detach && self.state == LteModemState::Detaching {
            self.ue.reset_to_idle();
            self.timers.stop_all();
            self.pending_sr = false;
            self.pending_bsr_bytes = 0;
            self.last_preamble_id = None;
            self.last_ul_grant = None;
            self.last_dci0 = None;
            self.power_ctrl.reset_tpc();
            self.state = LteModemState::Idle;
            return;
        }

        if expired.inactivity && matches!(self.state, LteModemState::Attached(_)) {
            self.timers.stop_all();
            self.recover_to_cell_selected();
        }
    }

    /// Resets L2/L3 state (zeroising derived keys) and re-camps onto the cached serving cell.
    fn recover_to_cell_selected(&mut self) {
        let cached = match (
            self.ue.mib().copied(),
            self.ue.sib1().copied(),
            self.ue.sib2().copied(),
        ) {
            (Some(mib), Some(sib1), Some(sib2)) => Some((mib, sib1, sib2)),
            _ => None,
        };
        self.ue.reset_to_idle();
        self.pending_sr = false;
        self.pending_bsr_bytes = 0;
        self.last_preamble_id = None;
        self.last_ul_grant = None;
        self.last_dci0 = None;
        self.power_ctrl.reset_tpc();
        if let Some((mib, sib1, sib2)) = cached {
            let mut s1 = [0u8; 256];
            let mut s2 = [0u8; 256];
            if let (Ok(l1), Ok(l2)) = (sib1.encode(&mut s1), sib2.encode(&mut s2)) {
                if self.ue.select_cell(mib, &s1[..l1], &s2[..l2]).is_ok() {
                    self.state = LteModemState::CellSelected;
                    return;
                }
            }
        }
        self.state = LteModemState::Idle;
    }
}

fn build_harq_scheduler(cell: &CellInfo, sib1: &Sib1, sib2: &Sib2) -> Option<UlHarqScheduler> {
    let spec = band_by_number(sib1.freq_band_indicator)?;
    let dl_freq_mhz = if spec.contains_dl_mhz(cell.freq_mhz) {
        cell.freq_mhz
    } else if cell.earfcn != 0 {
        spec.dl_freq_mhz_for_earfcn(cell.earfcn)
            .map(|f| f as u16)
            .filter(|&f| spec.contains_dl_mhz(f))
            .unwrap_or(spec.dl_low_mhz)
    } else {
        spec.dl_low_mhz
    };

    let (tdd_cfg, ul_freq_mhz, retune_lead_us) = match spec.duplex {
        DuplexMode::Tdd => (
            sib1.tdd_config.map(|t| t.subframe_assignment).or(Some(1)),
            dl_freq_mhz,
            0u16,
        ),
        DuplexMode::Fdd => {
            let ul_from_sib2 = sib2
                .ul_earfcn
                .and_then(|e| spec.ul_freq_mhz_for_earfcn(e))
                .map(|f| f as u16)
                .filter(|&f| spec.contains_ul_mhz(f));
            let ul = ul_from_sib2.unwrap_or_else(|| {
                let shifted = dl_freq_mhz.saturating_sub(spec.retune_delta_mhz);
                if spec.contains_ul_mhz(shifted) {
                    shifted
                } else {
                    spec.ul_low_mhz
                }
            });
            (None, ul, DEFAULT_FDD_RETUNE_LEAD_US)
        }
    };

    UlHarqScheduler::new(spec, tdd_cfg, dl_freq_mhz, ul_freq_mhz, retune_lead_us).ok()
}

// ---------------------------------------------------------------------------
// TDD UE Frame Driver (3GPP Release 8/9 TDD Config 1, SSP 0, 6 PRB)
// ---------------------------------------------------------------------------

/// Samples per 10 ms LTE radio frame at 1.92 MS/s.
pub const FRAME_SAMPLES_1P92M: usize = 19_200;
/// Samples from SF 0/5 start to TDD PSS FFT start (`1920 + 284 = 2204`, SF 1/6 DwPTS symbol 2).
pub const TDD_PSS_FFT_OFFSET_FROM_HALF_FRAME: isize = 2_204;

/// Computes the exact sample offset of `SF 0` within a `19,200`-sample circular frame buffer
/// given the detected TDD PSS FFT-start sample index and whether the accompanying SSS was in `SF 5`.
///
/// Matches architecture spec `#6`:
/// `(pss_idx - 2204 - if is_sf5 { 9600 } else { 0 }).rem_euclid(19_200)`.
#[inline]
pub fn tdd_sf0_offset_from_pss(pss_idx: isize, is_sf5: bool) -> usize {
    let half_frame_bias = if is_sf5 { 9_600 } else { 0 };
    (pss_idx - TDD_PSS_FFT_OFFSET_FROM_HALF_FRAME - half_frame_bias)
        .rem_euclid(FRAME_SAMPLES_1P92M as isize) as usize
}

/// Returns `true` when `sf` is a cell-specific SRS subframe under TDD Config 1 with
/// `srs-SubframeConfig = 2` (`sc2`: `Delta_SFC = {1, 3}` => `SF 3` and `SF 8`).
#[inline]
pub const fn tdd_cfg1_is_srs_shortened_ul(sf: u8) -> bool {
    sf == 3 || sf == 8
}

/// Number of SC-FDMA symbols carried by PUSCH/PUCCH in a TDD Config 1 UL subframe under `sc2`.
#[inline]
pub const fn tdd_cfg1_ul_symbols(sf: u8) -> u8 {
    if tdd_cfg1_is_srs_shortened_ul(sf) {
        13
    } else {
        14
    }
}

/// High-level phase of the TDD Config 1 UE frame driver.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TddUePhase {
    Idle,
    SendPrachMsg1,
    WaitRarMsg2,
    SendMsg3,
    WaitMsg4,
    Connected,
    Attached,
}

/// Action emitted by [`TddUeFrameDriver`] for a given `(sfn, sf)` subframe tick.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TddUeTxAction {
    None,
    /// Transmit PRACH Format 0 preamble (`Msg1`) in `(even SFN, SF 3)`.
    PrachMsg1 { rapid: u8 },
    /// Transmit `Msg3` (`RRCConnectionRequest`) in `(odd SFN, SF 7)` (or granted UL SF).
    PuschMsg3 { mcs: u8, prb_start: u8, prb_len: u8, shortened_srs: bool },
    /// Transmit scheduled PUSCH UL PDU.
    PuschData { mcs: u8, prb_start: u8, prb_len: u8, shortened_srs: bool },
    /// Transmit PUCCH Format 1a SR / bundled HARQ-ACK.
    Pucch { sr: bool, harq_ack: Option<bool>, shortened_srs: bool },
}

/// Lightweight `#![no_std]` TDD Config 1 frame-timing driver wrapping [`LteModem`].
///
/// Drives the exact 3GPP Release 8/9 TDD Config 1 / SSP 0 / `prach-ConfigIndex = 0` /
/// `srs-SubframeConfig = 2` attach sequence:
/// `Msg1 (PRACH even SF 3) -> Msg2 (RAR even SF 9) -> Msg3 (PUSCH odd SF 7) ->
///  Msg4 (LCID 0x1C + RRCSetup) -> NAS AKA/SMC -> RRC SMC/Reconfig -> DRB1 IPv4`.
pub struct TddUeFrameDriver {
    pub phase: TddUePhase,
    pub sf0_offset: usize,
    pub chosen_rapid: u8,
    pub msg3_target_abs_sf: Option<u32>,
    pub msg3_grant: Option<RarUlGrant20>,
    pub tc_rnti: Option<u16>,
    pub sr_pending: bool,
    pub dl_ack_pending_for_sf: Option<(u32, bool)>,
    pub msg4_contention_resolved: bool,
    pub expected_ue_id_48: [u8; 6],
    pub srs_sc2_enabled: bool,
    pub last_ul_shortened: bool,
    pub prach_tx_count: u32,
    pub msg3_tx_count: u32,
}

impl Default for TddUeFrameDriver {
    fn default() -> Self {
        Self::new()
    }
}

impl TddUeFrameDriver {
    pub const fn new() -> Self {
        Self {
            phase: TddUePhase::Idle,
            sf0_offset: 0,
            chosen_rapid: 7,
            msg3_target_abs_sf: None,
            msg3_grant: None,
            tc_rnti: None,
            sr_pending: false,
            dl_ack_pending_for_sf: None,
            msg4_contention_resolved: false,
            expected_ue_id_48: [0u8; 6],
            srs_sc2_enabled: true,
            last_ul_shortened: false,
            prach_tx_count: 0,
            msg3_tx_count: 0,
        }
    }

    /// Locks TDD radio frame timing from a detected PSS index and `SF 5` flag.
    pub fn lock_from_pss(&mut self, pss_idx: isize, is_sf5: bool) -> usize {
        self.sf0_offset = tdd_sf0_offset_from_pss(pss_idx, is_sf5);
        self.sf0_offset
    }

    /// Arms a random access attempt using `rapid` and the 48-bit contention identity (from Msg3).
    pub fn start_attach(&mut self, rapid: u8, ue_id_48: [u8; 6]) {
        self.chosen_rapid = rapid & 0x3F;
        self.expected_ue_id_48 = ue_id_48;
        self.msg3_target_abs_sf = None;
        self.msg3_grant = None;
        self.tc_rnti = None;
        self.msg4_contention_resolved = false;
        self.phase = TddUePhase::SendPrachMsg1;
    }

    /// Records a decoded `RAR` (`Msg2`) received at `(sfn, sf)` (typically even `SF 9`).
    /// Per TS 36.213 §6.1.1, `Msg3` is scheduled at the first UL subframe `>= n + 6`
    /// (`even SF 9` => `odd SF 7`, `k_1 = 8`).
    pub fn on_rar_received(&mut self, sfn: u16, sf: u8, rar: &MacRar) -> LteResult<u32> {
        if self.phase != TddUePhase::WaitRarMsg2 {
            return Err(LteError::InvalidState);
        }
        if rar.rapid != self.chosen_rapid {
            return Err(LteError::NotFound);
        }
        let grant = RarUlGrant20::from_bits(rar.ul_grant)?;
        let rx_abs = (sfn as u32) * 10 + (sf as u32);
        let mut target = rx_abs + 6 + u32::from(grant.ul_delay);
        // Advance to the first UL subframe in TDD Config 1: SF in {2, 3, 7, 8},
        // avoiding PRACH exclusive `(even SFN, SF 3)`.
        loop {
            let t_sfn = (target / 10) & 0x03FF;
            let t_sf = (target % 10) as u8;
            let is_ul = matches!(t_sf, 2 | 3 | 7 | 8);
            let is_prach = t_sfn % 2 == 0 && t_sf == 3;
            if is_ul && !is_prach {
                break;
            }
            target += 1;
        }
        self.tc_rnti = Some(rar.tc_rnti);
        self.msg3_grant = Some(grant);
        self.msg3_target_abs_sf = Some(target);
        self.phase = TddUePhase::SendMsg3;
        Ok(target)
    }

    /// Checks a `Msg4` contention resolution CE (`LCID 0x1C`) against `expected_ue_id_48`.
    pub fn on_contention_resolution(&mut self, ce_48: &[u8; 6]) -> bool {
        if ce_48 == &self.expected_ue_id_48 {
            self.msg4_contention_resolved = true;
            if self.phase == TddUePhase::WaitMsg4 {
                self.phase = TddUePhase::Connected;
            }
            true
        } else {
            false
        }
    }

    /// Advances the driver into [`TddUePhase::Attached`] once `LteModem` completes bearer activation.
    pub fn mark_attached(&mut self) {
        self.phase = TddUePhase::Attached;
    }

    /// Returns whether UL subframe `sf` is SRS-shortened (13 symbols) under `sc2`.
    #[inline]
    pub const fn is_ul_shortened(&self, sf: u8) -> bool {
        self.srs_sc2_enabled && tdd_cfg1_is_srs_shortened_ul(sf)
    }

    /// Steps the UE frame driver for one `(sfn, sf)` subframe tick and returns the TX action.
    pub fn step_subframe(&mut self, sfn: u16, sf: u8) -> TddUeTxAction {
        let abs_sf = (sfn as u32) * 10 + (sf as u32);
        let shortened = self.is_ul_shortened(sf);
        match self.phase {
            TddUePhase::SendPrachMsg1 => {
                // prach-ConfigIndex = 0: even SFN, SF 3.
                if sfn % 2 == 0 && sf == 3 {
                    self.prach_tx_count = self.prach_tx_count.saturating_add(1);
                    self.phase = TddUePhase::WaitRarMsg2;
                    return TddUeTxAction::PrachMsg1 {
                        rapid: self.chosen_rapid,
                    };
                }
            }
            TddUePhase::SendMsg3 => {
                if self.msg3_target_abs_sf == Some(abs_sf) {
                    let (prb_start, prb_len) = self
                        .msg3_grant
                        .and_then(|g| g.decode_alloc(6).ok())
                        .unwrap_or((1, 2));
                    let mcs = self.msg3_grant.map(|g| g.mcs).unwrap_or(2);
                    self.last_ul_shortened = shortened;
                    self.msg3_tx_count = self.msg3_tx_count.saturating_add(1);
                    self.phase = TddUePhase::WaitMsg4;
                    return TddUeTxAction::PuschMsg3 {
                        mcs,
                        prb_start,
                        prb_len,
                        shortened_srs: shortened,
                    };
                }
            }
            TddUePhase::Connected | TddUePhase::Attached => {
                if let Some((ack_sf, ack)) = self.dl_ack_pending_for_sf {
                    if ack_sf == abs_sf {
                        self.dl_ack_pending_for_sf = None;
                        self.last_ul_shortened = shortened;
                        let sr = self.sr_pending && sfn % 2 == 0 && sf == 2;
                        if sr {
                            self.sr_pending = false;
                        }
                        return TddUeTxAction::Pucch {
                            sr,
                            harq_ack: Some(ack),
                            shortened_srs: shortened,
                        };
                    }
                }
                if self.sr_pending && sfn % 2 == 0 && sf == 2 {
                    self.sr_pending = false;
                    self.last_ul_shortened = shortened;
                    return TddUeTxAction::Pucch {
                        sr: true,
                        harq_ack: None,
                        shortened_srs: shortened,
                    };
                }
            }
            _ => {}
        }
        TddUeTxAction::None
    }
}
