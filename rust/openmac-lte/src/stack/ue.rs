//! LTE Release 8/9 UE L2/L3 protocol state machine (`LteUe`).
//!
//! State progression enforced strictly:
//! `Idle -> CellSelected -> RrcConnecting -> RrcConnected -> NasAuthenticating -> NasSecured -> Attached(BearerInfo)`.

use crate::stack::l2::{
    mac_demux_pdu, mac_mux_pdu, rlc_tm_decode, rlc_tm_encode, DrbSnLen, MacDirection, MacRar,
    MacSduSlice, PdcpDrbEntity, PdcpSrbEntity, RlcAmEntity, LCID_CCCH, LCID_DL_TA_CMD,
    LCID_DRB_MIN, LCID_SRB1, MAX_MAC_SDUS, RLC_AM_MAX_SEG_DATA, RLC_AM_SLOTS,
};
use crate::stack::nas::{
    unwrap_nas_security, wrap_nas_security, ActivateDefaultEpsBearerContextAccept, AttachComplete,
    AttachRequest, AuthenticationFailure, AuthenticationResponse, DetachRequest, EmmInformation,
    Guti, IdentityResponse, NasMessage, PdnConnectivityRequest, EMM_CAUSE_SYNCH_FAILURE,
    MAX_APN_LEN, SHT_INTEGRITY_AND_CIPHERED, SHT_INTEGRITY_CIPHERED_NEW_EPS_CTX,
    SHT_INTEGRITY_NEW_EPS_CTX,
};
use crate::stack::traits::{
    zeroize_bytes, AuthOutcome, BearerInfo, CipherAlgo, Direction, IntegrityAlgo, IpSink, MibInfo,
    NasSecurity, PdcpSecurity, RrcConfig, UsimAuth,
};
use crate::stack::uper::{
    DlDcchMessage, EstablishmentCause, InitialUeIdentity, NasContainer,
    RrcConnectionReconfigurationComplete, RrcConnectionRequest, RrcConnectionSetup,
    RrcConnectionSetupComplete, RrcSecurityModeComplete, Sib1, Sib2, UlInformationTransfer,
};
use crate::{LteError, LteResult};

/// Default RLC AM PDU size cap used for SRB1 control segments.
pub const DEFAULT_SRB_PDU_BYTES: usize = 200;
/// Maximum IPv4 packet size buffered inside `LteUe` during UL/DL PDCP framing.
pub const MAX_IP_FRAME_LEN: usize = 1500;
/// Maximum SRB1 reassembled SDU size.
const MAX_SRB_SDU_LEN: usize = 320;

/// Strict UE attach state machine states.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UeState {
    Idle,
    CellSelected,
    RrcConnecting,
    RrcConnected,
    NasAuthenticating,
    NasSecured,
    Attached(BearerInfo),
}

/// Static configuration provided when constructing an `LteUe` instance.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UeConfig {
    pub apn: [u8; MAX_APN_LEN],
    pub apn_len: u8,
    pub ue_net_cap: [u8; 4],
    pub ue_net_cap_len: u8,
    pub establishment_cause: EstablishmentCause,
    pub random_ue_id: [u8; 5],
    pub srb_max_pdu_bytes: usize,
}

impl Default for UeConfig {
    fn default() -> Self {
        Self {
            apn: [0u8; MAX_APN_LEN],
            apn_len: 0,
            ue_net_cap: [0xE0, 0xE0, 0x00, 0x00], // EEA0/1/2 + EIA0/1/2
            ue_net_cap_len: 2,
            establishment_cause: EstablishmentCause::MoSignalling,
            random_ue_id: [0x11, 0x22, 0x33, 0x44, 0x55],
            srb_max_pdu_bytes: DEFAULT_SRB_PDU_BYTES,
        }
    }
}

impl UeConfig {
    pub fn with_apn(mut self, apn: &[u8]) -> LteResult<Self> {
        if apn.len() > MAX_APN_LEN {
            return Err(LteError::InvalidArg);
        }
        self.apn = [0u8; MAX_APN_LEN];
        self.apn[..apn.len()].copy_from_slice(apn);
        self.apn_len = apn.len() as u8;
        Ok(self)
    }
}

/// Pure-Rust, zero-heap LTE UE L2/L3 protocol state machine.
pub struct LteUe {
    state: UeState,
    config: UeConfig,
    mib: Option<MibInfo>,
    sib1: Option<Sib1>,
    sib2: Option<Sib2>,
    rrc_config: RrcConfig,
    drb_lcid: u8,
    last_ta: u8,
    guti: Option<Guti>,
    nas_cipher_algo: CipherAlgo,
    nas_integrity_algo: IntegrityAlgo,
    nas_sec_active: bool,
    ul_nas_count: u32,
    dl_nas_count: u32,
    k_asme: [u8; 32],
    k_enb: [u8; 32],
    k_nas_enc: [u8; 16],
    k_nas_int: [u8; 16],
    k_rrc_enc: [u8; 16],
    k_rrc_int: [u8; 16],
    k_up_enc: [u8; 16],
    srb1_pdcp: PdcpSrbEntity,
    drb1_pdcp: PdcpDrbEntity,
    srb1_rlc: RlcAmEntity,
    drb1_rlc: RlcAmEntity,
    auth_sync_failures: u32,
    emm_info: Option<EmmInformation>,
}

impl Drop for LteUe {
    fn drop(&mut self) {
        self.zeroize_keys();
    }
}

impl LteUe {
    pub const fn new(config: UeConfig) -> Self {
        Self {
            state: UeState::Idle,
            config,
            mib: None,
            sib1: None,
            sib2: None,
            rrc_config: RrcConfig {
                c_rnti: 0,
                drb_id: 1,
                eps_bearer_id: 5,
                drb_pdcp_sn_12bit: true,
                srb1_configured: false,
                srb2_configured: false,
                drb1_configured: false,
                cipher_algo: CipherAlgo::Eea0,
                integrity_algo: IntegrityAlgo::Eia0,
            },
            drb_lcid: LCID_DRB_MIN,
            last_ta: 0,
            guti: None,
            nas_cipher_algo: CipherAlgo::Eea0,
            nas_integrity_algo: IntegrityAlgo::Eia0,
            nas_sec_active: false,
            ul_nas_count: 0,
            dl_nas_count: 0,
            k_asme: [0u8; 32],
            k_enb: [0u8; 32],
            k_nas_enc: [0u8; 16],
            k_nas_int: [0u8; 16],
            k_rrc_enc: [0u8; 16],
            k_rrc_int: [0u8; 16],
            k_up_enc: [0u8; 16],
            srb1_pdcp: PdcpSrbEntity::new(1),
            drb1_pdcp: PdcpDrbEntity::new(1, DrbSnLen::Bits12),
            srb1_rlc: RlcAmEntity::new(),
            drb1_rlc: RlcAmEntity::new(),
            auth_sync_failures: 0,
            emm_info: None,
        }
    }

    /// Initialises an `LteUe` directly in caller-allocated memory (e.g. PSRAM) without
    /// constructing ~17 KiB of RLC AM buffers on the stack.
    ///
    /// # Safety
    /// `dst` must be properly aligned, non-null, and valid for writes of `size_of::<Self>()` bytes.
    pub unsafe fn init_in_place(dst: *mut Self, config: UeConfig) {
        core::ptr::write_bytes(dst, 0, 1);
        core::ptr::write(core::ptr::addr_of_mut!((*dst).state), UeState::Idle);
        core::ptr::write(core::ptr::addr_of_mut!((*dst).config), config);
        core::ptr::write(core::ptr::addr_of_mut!((*dst).mib), None);
        core::ptr::write(core::ptr::addr_of_mut!((*dst).sib1), None);
        core::ptr::write(core::ptr::addr_of_mut!((*dst).sib2), None);
        core::ptr::write(
            core::ptr::addr_of_mut!((*dst).rrc_config),
            RrcConfig {
                c_rnti: 0,
                drb_id: 1,
                eps_bearer_id: 5,
                drb_pdcp_sn_12bit: true,
                srb1_configured: false,
                srb2_configured: false,
                drb1_configured: false,
                cipher_algo: CipherAlgo::Eea0,
                integrity_algo: IntegrityAlgo::Eia0,
            },
        );
        core::ptr::write(core::ptr::addr_of_mut!((*dst).drb_lcid), LCID_DRB_MIN);
        core::ptr::write(core::ptr::addr_of_mut!((*dst).guti), None);
        core::ptr::write(
            core::ptr::addr_of_mut!((*dst).nas_cipher_algo),
            CipherAlgo::Eea0,
        );
        core::ptr::write(
            core::ptr::addr_of_mut!((*dst).nas_integrity_algo),
            IntegrityAlgo::Eia0,
        );
        core::ptr::write(
            core::ptr::addr_of_mut!((*dst).srb1_pdcp),
            PdcpSrbEntity::new(1),
        );
        core::ptr::write(
            core::ptr::addr_of_mut!((*dst).drb1_pdcp),
            PdcpDrbEntity::new(1, DrbSnLen::Bits12),
        );
        RlcAmEntity::init_in_place(core::ptr::addr_of_mut!((*dst).srb1_rlc));
        RlcAmEntity::init_in_place(core::ptr::addr_of_mut!((*dst).drb1_rlc));
        core::ptr::write(core::ptr::addr_of_mut!((*dst).emm_info), None);
    }

    pub fn zeroize_keys(&mut self) {
        zeroize_bytes(&mut self.k_asme);
        zeroize_bytes(&mut self.k_enb);
        zeroize_bytes(&mut self.k_nas_enc);
        zeroize_bytes(&mut self.k_nas_int);
        zeroize_bytes(&mut self.k_rrc_enc);
        zeroize_bytes(&mut self.k_rrc_int);
        zeroize_bytes(&mut self.k_up_enc);
    }

    #[inline]
    pub const fn state(&self) -> UeState {
        self.state
    }

    #[inline]
    pub const fn bearer(&self) -> Option<BearerInfo> {
        match self.state {
            UeState::Attached(b) => Some(b),
            _ => None,
        }
    }

    #[inline]
    pub const fn rrc_config(&self) -> &RrcConfig {
        &self.rrc_config
    }

    #[inline]
    pub const fn guti(&self) -> Option<Guti> {
        self.guti
    }

    #[inline]
    pub const fn auth_sync_failures(&self) -> u32 {
        self.auth_sync_failures
    }

    #[inline]
    pub const fn last_timing_advance(&self) -> u8 {
        self.last_ta
    }

    #[inline]
    pub const fn sib1(&self) -> Option<&Sib1> {
        self.sib1.as_ref()
    }

    #[inline]
    pub const fn sib2(&self) -> Option<&Sib2> {
        self.sib2.as_ref()
    }

    #[inline]
    pub const fn mib(&self) -> Option<&MibInfo> {
        self.mib.as_ref()
    }

    #[inline]
    pub const fn emm_info(&self) -> Option<&EmmInformation> {
        self.emm_info.as_ref()
    }

    /// Resets the UE back to `Idle`, clearing all bearers and derived keys.
    pub fn reset_to_idle(&mut self) {
        self.zeroize_keys();
        self.state = UeState::Idle;
        self.nas_sec_active = false;
        self.ul_nas_count = 0;
        self.dl_nas_count = 0;
        self.rrc_config = RrcConfig::default();
        self.drb_lcid = LCID_DRB_MIN;
        self.guti = None;
        self.emm_info = None;
        self.srb1_pdcp.reset();
        self.drb1_pdcp.configure(1, DrbSnLen::Bits12);
        self.drb1_pdcp = PdcpDrbEntity::new(1, DrbSnLen::Bits12);
        self.srb1_rlc.reset();
        self.drb1_rlc.reset();
    }

    /// Decodes `SIB1` and `SIB2` UPER payloads and transitions `Idle -> CellSelected`.
    pub fn select_cell(
        &mut self,
        mib: MibInfo,
        sib1_uper: &[u8],
        sib2_uper: &[u8],
    ) -> LteResult<()> {
        if self.state != UeState::Idle {
            return Err(LteError::InvalidState);
        }
        let sib1 = Sib1::decode(sib1_uper)?;
        if sib1.cell_barred {
            return Err(LteError::InvalidState);
        }
        let sib2 = Sib2::decode(sib2_uper)?;
        self.mib = Some(mib);
        self.sib1 = Some(sib1);
        self.sib2 = Some(sib2);
        self.state = UeState::CellSelected;
        Ok(())
    }

    /// Encodes `RrcConnectionRequest` -> RLC TM -> MAC UL-SCH (`LCID_CCCH`).
    /// Transitions `CellSelected -> RrcConnecting`.
    pub fn build_rrc_connection_request(&mut self, out_mac: &mut [u8]) -> LteResult<usize> {
        if self.state != UeState::CellSelected {
            return Err(LteError::InvalidState);
        }
        let req = RrcConnectionRequest {
            ue_identity: InitialUeIdentity::RandomValue(self.config.random_ue_id),
            establishment_cause: self.config.establishment_cause,
        };
        let mut rrc_buf = [0u8; 8];
        let rrc_len = req.encode(&mut rrc_buf)?;
        let mut tm_buf = [0u8; 8];
        let tm_len = rlc_tm_encode(&rrc_buf[..rrc_len], &mut tm_buf)?;
        let mac_len = mac_mux_pdu(
            MacDirection::UlSch,
            &[MacSduSlice {
                lcid: LCID_CCCH,
                payload: &tm_buf[..tm_len],
            }],
            0,
            out_mac,
        )?;
        self.state = UeState::RrcConnecting;
        Ok(mac_len)
    }

    /// Processes a Random Access Response PDU while in `RrcConnecting`.
    pub fn on_rar(&mut self, rar_pdu: &[u8], expected_rapid: Option<u8>) -> LteResult<u16> {
        if self.state != UeState::RrcConnecting {
            return Err(LteError::InvalidState);
        }
        let rar = MacRar::decode_matching(rar_pdu, expected_rapid)?;
        self.rrc_config.c_rnti = rar.tc_rnti;
        Ok(rar.tc_rnti)
    }

    /// Processes an incoming downlink MAC DL-SCH PDU through `MAC -> RLC -> PDCP -> RRC -> NAS/IP`.
    pub fn on_dl_mac_pdu<P: PdcpSecurity, N: NasSecurity, U: UsimAuth, I: IpSink>(
        &mut self,
        dl_mac: &[u8],
        pdcp_sec: &P,
        nas_sec: &N,
        usim: &mut U,
        ip_sink: &mut I,
    ) -> LteResult<()> {
        let empty = MacSduSlice {
            lcid: 0,
            payload: &[],
        };
        let mut items = [empty; MAX_MAC_SDUS];
        let count = mac_demux_pdu(MacDirection::DlSch, dl_mac, &mut items)?;
        for item in items.iter().take(count) {
            match item.lcid {
                LCID_DL_TA_CMD => {
                    if let Some(&b) = item.payload.first() {
                        self.last_ta = b & 0x3F;
                    }
                }
                LCID_CCCH => {
                    let rrc_bytes = rlc_tm_decode(item.payload);
                    self.handle_dl_ccch(rrc_bytes, pdcp_sec, usim)?;
                }
                LCID_SRB1 => {
                    if !self.rrc_config.srb1_configured {
                        return Err(LteError::InvalidState);
                    }
                    if RlcAmEntity::is_control_pdu(item.payload) {
                        let _ = self.srb1_rlc.process_status_pdu(item.payload)?;
                    } else {
                        let mut sdu = [0u8; MAX_SRB_SDU_LEN];
                        if let Some(len) = self.srb1_rlc.receive_amd(item.payload, &mut sdu)? {
                            self.handle_srb1_pdcp(&sdu[..len], pdcp_sec, nas_sec, usim)?;
                            while let Some(more) = self.srb1_rlc.drain_reassembled(&mut sdu)? {
                                self.handle_srb1_pdcp(&sdu[..more], pdcp_sec, nas_sec, usim)?;
                            }
                        }
                    }
                }
                lcid if lcid == self.drb_lcid && self.rrc_config.drb1_configured => {
                    if RlcAmEntity::is_control_pdu(item.payload) {
                        let _ = self.drb1_rlc.process_status_pdu(item.payload)?;
                    } else {
                        self.handle_drb1_amd(item.payload, pdcp_sec, ip_sink)?;
                    }
                }
                _ => {
                    // Ignore unconfigured logical channels.
                }
            }
        }
        Ok(())
    }

    fn handle_drb1_amd<P: PdcpSecurity, I: IpSink>(
        &mut self,
        amd: &[u8],
        pdcp_sec: &P,
        ip_sink: &mut I,
    ) -> LteResult<()> {
        if !matches!(self.state, UeState::Attached(_)) {
            return Err(LteError::InvalidState);
        }
        let mut pdcp_pdu = [0u8; MAX_IP_FRAME_LEN + 2];
        if let Some(len) = self.drb1_rlc.receive_amd(amd, &mut pdcp_pdu)? {
            self.deliver_drb1_pdcp(&pdcp_pdu[..len], pdcp_sec, ip_sink)?;
            while let Some(more) = self.drb1_rlc.drain_reassembled(&mut pdcp_pdu)? {
                self.deliver_drb1_pdcp(&pdcp_pdu[..more], pdcp_sec, ip_sink)?;
            }
        }
        Ok(())
    }

    fn deliver_drb1_pdcp<P: PdcpSecurity, I: IpSink>(
        &mut self,
        pdcp_pdu: &[u8],
        pdcp_sec: &P,
        ip_sink: &mut I,
    ) -> LteResult<()> {
        let mut ip_buf = [0u8; MAX_IP_FRAME_LEN];
        let ip_len = self.drb1_pdcp.rx_unprotect(
            pdcp_pdu,
            Direction::Downlink,
            &self.k_up_enc,
            pdcp_sec,
            &mut ip_buf,
        )?;
        ip_sink.on_dl_ipv4(&ip_buf[..ip_len])
    }

    fn handle_dl_ccch<P: PdcpSecurity, U: UsimAuth>(
        &mut self,
        rrc_bytes: &[u8],
        pdcp_sec: &P,
        usim: &mut U,
    ) -> LteResult<()> {
        if self.state != UeState::RrcConnecting {
            return Err(LteError::InvalidState);
        }
        let setup = RrcConnectionSetup::decode(rrc_bytes)?;
        self.rrc_config.srb1_configured = true;
        self.srb1_pdcp.reset();
        self.srb1_rlc.reset();

        // Build plain NAS AttachRequest embedding PDN Connectivity Request.
        let imsi_bytes = usim.imsi();
        if imsi_bytes.len() < 6 || imsi_bytes.len() > 15 {
            return Err(LteError::InvalidArg);
        }
        let mut imsi = [0u8; 15];
        imsi[..imsi_bytes.len()].copy_from_slice(imsi_bytes);
        let pdn_req = PdnConnectivityRequest::with_apn(&self.config.apn[..self.config.apn_len as usize])?;
        let attach_req = NasMessage::AttachRequest(AttachRequest {
            ksi: 7, // no key available
            attach_type: 1,
            imsi,
            imsi_len: imsi_bytes.len() as u8,
            ue_net_cap: self.config.ue_net_cap,
            ue_net_cap_len: self.config.ue_net_cap_len,
            esm_pdn_req: pdn_req,
        });
        let mut nas_buf = [0u8; 192];
        let nas_len = attach_req.encode(&mut nas_buf)?;
        let setup_complete = RrcConnectionSetupComplete {
            rrc_transaction_id: setup.rrc_transaction_id,
            selected_plmn_identity: 1,
            dedicated_info_nas: NasContainer::from_slice(&nas_buf[..nas_len])?,
        };
        let mut rrc_buf = [0u8; MAX_SRB_SDU_LEN];
        let rrc_len = setup_complete.encode(&mut rrc_buf)?;
        self.queue_srb1_rrc(&rrc_buf[..rrc_len], pdcp_sec)?;
        self.state = UeState::RrcConnected;
        Ok(())
    }

    fn handle_srb1_pdcp<P: PdcpSecurity, N: NasSecurity, U: UsimAuth>(
        &mut self,
        pdcp_pdu: &[u8],
        pdcp_sec: &P,
        nas_sec: &N,
        usim: &mut U,
    ) -> LteResult<()> {
        let mut rrc_buf = [0u8; MAX_SRB_SDU_LEN];
        // Per TS 36.331 §5.3.4.3, `SecurityModeCommand` arrives unciphered with `MAC-I`
        // computed using the freshly derived `K_RRCint`. Derive AS keys before verifying it.
        if self.state == UeState::NasSecured && !self.srb1_pdcp.is_integrity_active() {
            if pdcp_pdu.len() < 6 {
                return Err(LteError::BufferTooShort);
            }
            let raw_sdu = &pdcp_pdu[1..pdcp_pdu.len() - 4];
            if let Ok(DlDcchMessage::SecurityModeCommand(smc)) = DlDcchMessage::decode(raw_sdu) {
                nas_sec.derive_as_keys(
                    &self.k_enb,
                    smc.cipher_algo,
                    smc.integrity_algo,
                    &mut self.k_rrc_enc,
                    &mut self.k_rrc_int,
                    &mut self.k_up_enc,
                )?;
                self.srb1_pdcp
                    .set_algorithms(smc.cipher_algo, smc.integrity_algo);
                self.drb1_pdcp.set_cipher_algo(smc.cipher_algo);
                self.srb1_pdcp.enable_integrity();
                let verified_len = match self.srb1_pdcp.rx_unprotect(
                    pdcp_pdu,
                    Direction::Downlink,
                    &self.k_rrc_enc,
                    &self.k_rrc_int,
                    pdcp_sec,
                    &mut rrc_buf,
                ) {
                    Ok(n) => n,
                    Err(err) => {
                        self.srb1_pdcp.set_integrity(false);
                        return Err(err);
                    }
                };
                let DlDcchMessage::SecurityModeCommand(verified_smc) =
                    DlDcchMessage::decode(&rrc_buf[..verified_len])?
                else {
                    return Err(LteError::ParseError);
                };
                self.rrc_config.cipher_algo = verified_smc.cipher_algo;
                self.rrc_config.integrity_algo = verified_smc.integrity_algo;
                // Reply with `SecurityModeComplete` integrity-protected and unciphered.
                let resp = RrcSecurityModeComplete {
                    rrc_transaction_id: verified_smc.rrc_transaction_id,
                };
                let mut tx_buf = [0u8; 8];
                let tx_len = resp.encode(&mut tx_buf)?;
                self.queue_srb1_rrc(&tx_buf[..tx_len], pdcp_sec)?;
                // Activate ciphering for subsequent SRB1 TX/RX and DRB1 frames.
                self.srb1_pdcp.enable_cipher();
                self.drb1_pdcp.enable_cipher();
                return Ok(());
            }
        }

        let rrc_len = self.srb1_pdcp.rx_unprotect(
            pdcp_pdu,
            Direction::Downlink,
            &self.k_rrc_enc,
            &self.k_rrc_int,
            pdcp_sec,
            &mut rrc_buf,
        )?;
        match DlDcchMessage::decode(&rrc_buf[..rrc_len])? {
            DlDcchMessage::DlInformationTransfer(dit) => {
                self.handle_dl_nas(dit.dedicated_info_nas.as_slice(), pdcp_sec, nas_sec, usim)?;
            }
            DlDcchMessage::RrcConnectionReconfiguration(reconf) => {
                if self.state != UeState::NasSecured {
                    return Err(LteError::InvalidState);
                }
                if !self.srb1_pdcp.is_integrity_active() || !self.srb1_pdcp.is_rx_cipher_active() {
                    return Err(LteError::AuthFailed);
                }
                if let Some(drb) = reconf.drb_to_add {
                    self.rrc_config.drb_id = drb.drb_id;
                    self.rrc_config.eps_bearer_id = drb.eps_bearer_id;
                    self.rrc_config.drb_pdcp_sn_12bit = drb.pdcp_sn_12bit;
                    self.rrc_config.drb1_configured = true;
                    self.drb_lcid = drb.logical_channel_id;
                    let sn_len = if drb.pdcp_sn_12bit {
                        DrbSnLen::Bits12
                    } else {
                        DrbSnLen::Bits7
                    };
                    self.drb1_pdcp.configure(drb.drb_id, sn_len);
                    self.drb1_pdcp.set_cipher_algo(self.rrc_config.cipher_algo);
                    self.drb1_pdcp.enable_cipher();
                    self.drb1_rlc.reset();
                }
                // Queue `RRCConnectionReconfigurationComplete`.
                let complete = RrcConnectionReconfigurationComplete {
                    rrc_transaction_id: reconf.rrc_transaction_id,
                };
                let mut tx_buf = [0u8; 8];
                let tx_len = complete.encode(&mut tx_buf)?;
                self.queue_srb1_rrc(&tx_buf[..tx_len], pdcp_sec)?;

                if reconf.dedicated_info_nas.len > 0 {
                    self.handle_dl_nas(
                        reconf.dedicated_info_nas.as_slice(),
                        pdcp_sec,
                        nas_sec,
                        usim,
                    )?;
                }
            }
            DlDcchMessage::RrcConnectionRelease(_) => {
                self.reset_to_idle();
            }
            DlDcchMessage::SecurityModeCommand(_) => {
                return Err(LteError::InvalidState);
            }
        }
        Ok(())
    }

    fn handle_dl_nas<P: PdcpSecurity, N: NasSecurity, U: UsimAuth>(
        &mut self,
        nas_bytes: &[u8],
        pdcp_sec: &P,
        nas_sec: &N,
        usim: &mut U,
    ) -> LteResult<()> {
        if nas_bytes.is_empty() {
            return Err(LteError::BufferTooShort);
        }
        let sht = nas_bytes[0] >> 4;
        if sht == SHT_INTEGRITY_NEW_EPS_CTX {
            if self.state != UeState::NasAuthenticating {
                return Err(LteError::InvalidState);
            }
            if nas_bytes.len() < 11 {
                return Err(LteError::BufferTooShort);
            }
            // Peek selected algorithms from plaintext payload to derive `K_NASenc` / `K_NASint`.
            let preview = NasMessage::decode(&nas_bytes[6..])?;
            let NasMessage::SecurityModeCommand(smc) = preview else {
                return Err(LteError::ParseError);
            };
            let mut k_enc = [0u8; 16];
            let mut k_int = [0u8; 16];
            nas_sec.derive_nas_keys(
                &self.k_asme,
                smc.cipher_algo,
                smc.integrity_algo,
                &mut k_enc,
                &mut k_int,
            )?;
            let mut plain = [0u8; 128];
            let (_sht, next_dl, plain_len) = unwrap_nas_security(
                smc.cipher_algo,
                smc.integrity_algo,
                self.dl_nas_count,
                Direction::Downlink,
                &k_enc,
                &k_int,
                nas_bytes,
                nas_sec,
                &mut plain,
            )?;
            let NasMessage::SecurityModeCommand(verified) = NasMessage::decode(&plain[..plain_len])?
            else {
                return Err(LteError::ParseError);
            };
            if verified.replayed_ue_net_cap_len != self.config.ue_net_cap_len
                || verified.replayed_ue_net_cap[..verified.replayed_ue_net_cap_len as usize]
                    != self.config.ue_net_cap[..self.config.ue_net_cap_len as usize]
            {
                return Err(LteError::AuthFailed);
            }
            self.k_nas_enc = k_enc;
            self.k_nas_int = k_int;
            self.nas_cipher_algo = verified.cipher_algo;
            self.nas_integrity_algo = verified.integrity_algo;
            self.nas_sec_active = true;
            self.dl_nas_count = next_dl;

            // Derive `K_eNB` from `K_ASME` and current UL NAS COUNT (0 for initial attach).
            nas_sec.derive_enb_key(&self.k_asme, self.ul_nas_count, &mut self.k_enb)?;
            let mut resp_plain = [0u8; 4];
            let resp_len = NasMessage::SecurityModeComplete.encode(&mut resp_plain)?;
            let mut resp_prot = [0u8; 16];
            let prot_len = wrap_nas_security(
                SHT_INTEGRITY_CIPHERED_NEW_EPS_CTX,
                self.nas_cipher_algo,
                self.nas_integrity_algo,
                self.ul_nas_count,
                Direction::Uplink,
                &self.k_nas_enc,
                &self.k_nas_int,
                &resp_plain[..resp_len],
                nas_sec,
                &mut resp_prot,
            )?;
            self.ul_nas_count = self.ul_nas_count.wrapping_add(1);
            self.queue_ul_nas(&resp_prot[..prot_len], pdcp_sec)?;
            self.state = UeState::NasSecured;
            return Ok(());
        }

        let mut plain_buf = [0u8; 256];
        let payload = if sht != 0 {
            if !self.nas_sec_active {
                return Err(LteError::AuthFailed);
            }
            let (_s, next_dl, plen) = unwrap_nas_security(
                self.nas_cipher_algo,
                self.nas_integrity_algo,
                self.dl_nas_count,
                Direction::Downlink,
                &self.k_nas_enc,
                &self.k_nas_int,
                nas_bytes,
                nas_sec,
                &mut plain_buf,
            )?;
            self.dl_nas_count = next_dl;
            &plain_buf[..plen]
        } else {
            nas_bytes
        };

        match NasMessage::decode(payload)? {
            NasMessage::AuthenticationRequest(auth_req) => {
                if !matches!(
                    self.state,
                    UeState::RrcConnected | UeState::NasAuthenticating
                ) {
                    return Err(LteError::InvalidState);
                }
                match usim.authenticate(&auth_req.rand, &auth_req.autn)? {
                    AuthOutcome::Success {
                        res,
                        res_len,
                        ck,
                        ik,
                        sqn_xor_ak,
                    } => {
                        let plmn = self
                            .sib1
                            .as_ref()
                            .ok_or(LteError::InvalidState)?
                            .plmn_list[0]
                            .plmn;
                        nas_sec.derive_asme(&ck, &ik, plmn, &sqn_xor_ak, &mut self.k_asme)?;
                        let mut full_res = [0u8; 16];
                        full_res[..res_len as usize].copy_from_slice(&res[..res_len as usize]);
                        let resp = NasMessage::AuthenticationResponse(AuthenticationResponse {
                            res: full_res,
                            res_len,
                        });
                        let mut out = [0u8; 24];
                        let len = resp.encode(&mut out)?;
                        self.queue_ul_nas(&out[..len], pdcp_sec)?;
                        self.state = UeState::NasAuthenticating;
                    }
                    AuthOutcome::SyncFailure { auts } => {
                        self.auth_sync_failures = self.auth_sync_failures.saturating_add(1);
                        let fail = NasMessage::AuthenticationFailure(AuthenticationFailure {
                            emm_cause: EMM_CAUSE_SYNCH_FAILURE,
                            auts: Some(auts),
                        });
                        let mut out = [0u8; 24];
                        let len = fail.encode(&mut out)?;
                        self.queue_ul_nas(&out[..len], pdcp_sec)?;
                        self.state = UeState::NasAuthenticating;
                    }
                }
            }
            NasMessage::AttachAccept(accept) => {
                if self.state != UeState::NasSecured || sht == 0 || !self.rrc_config.drb1_configured
                {
                    return Err(LteError::InvalidState);
                }
                self.guti = accept.guti;
                let bearer = accept.esm_activate_bearer.bearer;
                let complete = NasMessage::AttachComplete(AttachComplete {
                    esm_accept: ActivateDefaultEpsBearerContextAccept {
                        eps_bearer_id: bearer.eps_bearer_id,
                        pti: accept.esm_activate_bearer.pti,
                    },
                });
                let mut plain = [0u8; 16];
                let plen = complete.encode(&mut plain)?;
                let mut prot = [0u8; 24];
                let prot_len = wrap_nas_security(
                    SHT_INTEGRITY_AND_CIPHERED,
                    self.nas_cipher_algo,
                    self.nas_integrity_algo,
                    self.ul_nas_count,
                    Direction::Uplink,
                    &self.k_nas_enc,
                    &self.k_nas_int,
                    &plain[..plen],
                    nas_sec,
                    &mut prot,
                )?;
                self.ul_nas_count = self.ul_nas_count.wrapping_add(1);
                self.queue_ul_nas(&prot[..prot_len], pdcp_sec)?;
                self.state = UeState::Attached(bearer);
            }
            NasMessage::IdentityRequest(req) => {
                if req.id_type != 1 {
                    return Err(LteError::Unsupported);
                }
                let resp = NasMessage::IdentityResponse(IdentityResponse::from_digits(
                    1,
                    usim.imsi(),
                )?);
                let mut plain = [0u8; 16];
                let plen = resp.encode(&mut plain)?;
                if self.nas_sec_active {
                    let mut prot = [0u8; 24];
                    let prot_len = wrap_nas_security(
                        SHT_INTEGRITY_AND_CIPHERED,
                        self.nas_cipher_algo,
                        self.nas_integrity_algo,
                        self.ul_nas_count,
                        Direction::Uplink,
                        &self.k_nas_enc,
                        &self.k_nas_int,
                        &plain[..plen],
                        nas_sec,
                        &mut prot,
                    )?;
                    self.ul_nas_count = self.ul_nas_count.wrapping_add(1);
                    self.queue_ul_nas(&prot[..prot_len], pdcp_sec)?;
                } else {
                    self.queue_ul_nas(&plain[..plen], pdcp_sec)?;
                }
            }
            NasMessage::EmmInformation(info) => {
                self.emm_info = Some(info);
            }
            NasMessage::AttachReject(_)
            | NasMessage::AuthenticationReject
            | NasMessage::DetachAccept => {
                self.reset_to_idle();
            }
            _ => return Err(LteError::InvalidState),
        }
        Ok(())
    }

    fn queue_ul_nas<P: PdcpSecurity>(&mut self, nas_pdu: &[u8], pdcp_sec: &P) -> LteResult<()> {
        let ul_info = UlInformationTransfer {
            dedicated_info_nas: NasContainer::from_slice(nas_pdu)?,
        };
        let mut rrc_buf = [0u8; MAX_SRB_SDU_LEN];
        let rrc_len = ul_info.encode(&mut rrc_buf)?;
        self.queue_srb1_rrc(&rrc_buf[..rrc_len], pdcp_sec)
    }

    fn queue_srb1_rrc<P: PdcpSecurity>(&mut self, rrc_sdu: &[u8], pdcp_sec: &P) -> LteResult<()> {
        let mut pdcp_buf = [0u8; MAX_SRB_SDU_LEN + 8];
        let pdcp_len = self.srb1_pdcp.tx_protect(
            rrc_sdu,
            Direction::Uplink,
            &self.k_rrc_enc,
            &self.k_rrc_int,
            pdcp_sec,
            &mut pdcp_buf,
        )?;
        self.srb1_rlc
            .enqueue_sdu(&pdcp_buf[..pdcp_len], self.config.srb_max_pdu_bytes)?;
        Ok(())
    }

    /// Enqueues an uplink IPv4 packet on `DRB1` (requires `UeState::Attached`).
    pub fn send_ul_ipv4<P: PdcpSecurity>(
        &mut self,
        ipv4_packet: &[u8],
        pdcp_sec: &P,
        max_pdu_bytes: usize,
    ) -> LteResult<()> {
        if !matches!(self.state, UeState::Attached(_)) {
            return Err(LteError::InvalidState);
        }
        if ipv4_packet.len() > MAX_IP_FRAME_LEN {
            return Err(LteError::InvalidArg);
        }
        let mut pdcp_buf = [0u8; MAX_IP_FRAME_LEN + 2];
        let pdcp_len = self.drb1_pdcp.tx_protect(
            ipv4_packet,
            Direction::Uplink,
            &self.k_up_enc,
            pdcp_sec,
            &mut pdcp_buf,
        )?;
        self.drb1_rlc.enqueue_sdu(&pdcp_buf[..pdcp_len], max_pdu_bytes)?;
        Ok(())
    }

    /// Queues a security-protected `DetachRequest` on `SRB1`.
    pub fn initiate_detach<P: PdcpSecurity, N: NasSecurity>(
        &mut self,
        switch_off: bool,
        pdcp_sec: &P,
        nas_sec: &N,
    ) -> LteResult<()> {
        if !matches!(self.state, UeState::Attached(_)) {
            return Err(LteError::InvalidState);
        }
        let detach = NasMessage::DetachRequest(DetachRequest {
            switch_off,
            detach_type: 1,
            guti: self.guti,
        });
        let mut plain = [0u8; 24];
        let plen = detach.encode(&mut plain)?;
        let mut prot = [0u8; 32];
        let prot_len = wrap_nas_security(
            SHT_INTEGRITY_AND_CIPHERED,
            self.nas_cipher_algo,
            self.nas_integrity_algo,
            self.ul_nas_count,
            Direction::Uplink,
            &self.k_nas_enc,
            &self.k_nas_int,
            &plain[..plen],
            nas_sec,
            &mut prot,
        )?;
        self.ul_nas_count = self.ul_nas_count.wrapping_add(1);
        self.queue_ul_nas(&prot[..prot_len], pdcp_sec)
    }

    /// Emits the next pending uplink MAC UL-SCH PDU (SRB1 control/data or DRB1 control/data).
    pub fn poll_ul_mac_pdu<P: PdcpSecurity, I: IpSink>(
        &mut self,
        pdcp_sec: &P,
        ip_sink: &mut I,
        out_mac: &mut [u8],
        max_drb_pdu_bytes: usize,
    ) -> LteResult<Option<usize>> {
        let mut seg = [0u8; 300];
        if self.rrc_config.srb1_configured {
            if let Some(n) = self.srb1_rlc.build_status_pdu(&mut seg)? {
                let len = mac_mux_pdu(
                    MacDirection::UlSch,
                    &[MacSduSlice {
                        lcid: LCID_SRB1,
                        payload: &seg[..n],
                    }],
                    0,
                    out_mac,
                )?;
                return Ok(Some(len));
            }
            if let Some((_sn, n)) = self.srb1_rlc.poll_tx(&mut seg)? {
                let len = mac_mux_pdu(
                    MacDirection::UlSch,
                    &[MacSduSlice {
                        lcid: LCID_SRB1,
                        payload: &seg[..n],
                    }],
                    0,
                    out_mac,
                )?;
                return Ok(Some(len));
            }
        }
        if self.rrc_config.drb1_configured {
            if let Some(n) = self.drb1_rlc.build_status_pdu(&mut seg)? {
                let len = mac_mux_pdu(
                    MacDirection::UlSch,
                    &[MacSduSlice {
                        lcid: self.drb_lcid,
                        payload: &seg[..n],
                    }],
                    0,
                    out_mac,
                )?;
                return Ok(Some(len));
            }
            if !self.drb1_rlc.has_pending_tx() {
                if let UeState::Attached(bearer) = self.state {
                    // Ensure enough contiguous RLC AM TX slots exist for a max IPv4 packet before
                    // dequeuing from `ip_sink`, so packets are never popped and dropped on a full window.
                    let max_seg = max_drb_pdu_bytes
                        .saturating_sub(2)
                        .min(RLC_AM_MAX_SEG_DATA);
                    if max_seg > 0 {
                        let max_ip = (bearer.mtu as usize).clamp(20, MAX_IP_FRAME_LEN);
                        let max_needed_segs = (max_ip + 2).div_ceil(max_seg).min(RLC_AM_SLOTS);
                        if self.drb1_rlc.has_contiguous_tx_slots(max_needed_segs) {
                            let mut ip_buf = [0u8; MAX_IP_FRAME_LEN];
                            if let Some(ip_len) = ip_sink.poll_ul_ipv4(&mut ip_buf)? {
                                self.send_ul_ipv4(&ip_buf[..ip_len], pdcp_sec, max_drb_pdu_bytes)?;
                            }
                        }
                    }
                }
            }
            if let Some((_sn, n)) = self.drb1_rlc.poll_tx(&mut seg)? {
                let len = mac_mux_pdu(
                    MacDirection::UlSch,
                    &[MacSduSlice {
                        lcid: self.drb_lcid,
                        payload: &seg[..n],
                    }],
                    0,
                    out_mac,
                )?;
                return Ok(Some(len));
            }
        }
        Ok(None)
    }
}
