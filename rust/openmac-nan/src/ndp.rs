//! NDP (NAN Data Path) peer/session table with strict state transitions,
//! fixed capacity, and expiry.

use crate::attr::{NdpAttr, NdpStatus, NdpType};
use crate::discovery::ServiceId;
use crate::NanError;

/// Lifecycle state of an NDP session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NdpState {
    Idle,
    Requested,
    Responded,
    Confirmed,
    Active,
    Terminated,
}

/// Active or negotiating NAN Data Path session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NdpSession {
    pub ndp_id: u8,
    pub dialog_token: u8,
    pub initiator_ndi: [u8; 6],
    pub responder_ndi: Option<[u8; 6]>,
    pub peer_mac: [u8; 6],
    pub service_id: ServiceId,
    pub state: NdpState,
    pub security_required: bool,
    pub qos_required: bool,
    pub last_activity_ms: u64,
    pub ttl_ms: u64,
}

/// Event produced when [`NdpTable::on_rx_ndp`] processes an NDP attribute.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NdpEvent {
    Requested { initiator_ndi: [u8; 6], ndp_id: u8 },
    Responded { initiator_ndi: [u8; 6], ndp_id: u8 },
    Confirmed { initiator_ndi: [u8; 6], ndp_id: u8 },
    Activated { initiator_ndi: [u8; 6], ndp_id: u8 },
    Rejected { initiator_ndi: [u8; 6], ndp_id: u8 },
    Terminated { initiator_ndi: [u8; 6], ndp_id: u8 },
}

/// Fixed-capacity, alloc-free NDP peer/session table.
pub struct NdpTable<const MAX_SESSIONS: usize> {
    sessions: [Option<NdpSession>; MAX_SESSIONS],
    default_ttl_ms: u64,
    local_ndi: Option<[u8; 6]>,
}

impl<const MAX_SESSIONS: usize> NdpTable<MAX_SESSIONS> {
    /// Default session idle TTL: 30 seconds.
    pub const DEFAULT_TTL_MS: u64 = 30_000;

    pub const fn new() -> Self {
        Self {
            sessions: [None; MAX_SESSIONS],
            default_ttl_ms: Self::DEFAULT_TTL_MS,
            local_ndi: None,
        }
    }

    /// Construct a table that requires incoming NDP Requests to target `local_ndi`.
    pub const fn with_local_ndi(local_ndi: [u8; 6]) -> Self {
        Self {
            sessions: [None; MAX_SESSIONS],
            default_ttl_ms: Self::DEFAULT_TTL_MS,
            local_ndi: Some(local_ndi),
        }
    }

    /// Configure the local NDI address expected on incoming NDP Requests.
    pub fn set_local_ndi(&mut self, local_ndi: [u8; 6]) {
        self.local_ndi = Some(local_ndi);
    }

    /// Return the configured local NDI, if set.
    pub const fn local_ndi(&self) -> Option<[u8; 6]> {
        self.local_ndi
    }

    pub fn set_default_ttl_ms(&mut self, ttl_ms: u64) {
        self.default_ttl_ms = ttl_ms;
    }

    pub fn len(&self) -> usize {
        self.sessions.iter().filter(|s| s.is_some()).count()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn active_count(&self) -> usize {
        self.sessions
            .iter()
            .flatten()
            .filter(|s| s.state == NdpState::Active)
            .count()
    }

    pub fn get(&self, initiator_ndi: [u8; 6], ndp_id: u8) -> Option<&NdpSession> {
        self.sessions
            .iter()
            .flatten()
            .find(|s| s.initiator_ndi == initiator_ndi && s.ndp_id == ndp_id)
    }

    /// Initiate a new outbound NDP session in [`NdpState::Requested`].
    #[allow(clippy::too_many_arguments)]
    pub fn initiate(
        &mut self,
        ndp_id: u8,
        dialog_token: u8,
        initiator_ndi: [u8; 6],
        peer_mac: [u8; 6],
        service_id: ServiceId,
        security_required: bool,
        qos_required: bool,
        now_ms: u64,
    ) -> Result<(), NanError> {
        if self.get(initiator_ndi, ndp_id).is_some() {
            return Err(NanError::DuplicateEntry);
        }
        for slot in self.sessions.iter_mut() {
            if slot.is_none() {
                *slot = Some(NdpSession {
                    ndp_id,
                    dialog_token,
                    initiator_ndi,
                    responder_ndi: None,
                    peer_mac,
                    service_id,
                    state: NdpState::Requested,
                    security_required,
                    qos_required,
                    last_activity_ms: now_ms,
                    ttl_ms: self.default_ttl_ms,
                });
                return Ok(());
            }
        }
        Err(NanError::TableFull)
    }

    /// Process an incoming [`NdpAttr`] and apply strict state transitions.
    pub fn on_rx_ndp(
        &mut self,
        peer_mac: [u8; 6],
        service_id: ServiceId,
        attr: &NdpAttr<'_>,
        now_ms: u64,
    ) -> Result<NdpEvent, NanError> {
        match attr.ndp_type {
            NdpType::Request => {
                if let Some(expected_ndi) = self.local_ndi {
                    if attr.responder_ndi != Some(expected_ndi) {
                        return Err(NanError::InvalidFieldValue);
                    }
                }
                if self.get(attr.initiator_ndi, attr.ndp_id).is_some() {
                    return Err(NanError::DuplicateEntry);
                }
                let security_required = (attr.ndp_control & NdpAttr::CTRL_SECURITY_PRESENT) != 0;
                for slot in self.sessions.iter_mut() {
                    if slot.is_none() {
                        *slot = Some(NdpSession {
                            ndp_id: attr.ndp_id,
                            dialog_token: attr.dialog_token,
                            initiator_ndi: attr.initiator_ndi,
                            responder_ndi: attr.responder_ndi,
                            peer_mac,
                            service_id,
                            state: NdpState::Requested,
                            security_required,
                            qos_required: false,
                            last_activity_ms: now_ms,
                            ttl_ms: self.default_ttl_ms,
                        });
                        return Ok(NdpEvent::Requested {
                            initiator_ndi: attr.initiator_ndi,
                            ndp_id: attr.ndp_id,
                        });
                    }
                }
                Err(NanError::TableFull)
            }
            NdpType::Response => {
                let idx = self.find_index(attr.initiator_ndi, attr.ndp_id)?;
                let session = self.sessions[idx].as_mut().ok_or(NanError::NotFound)?;
                if session.state != NdpState::Requested {
                    return Err(NanError::InvalidNdpState);
                }
                if attr.status == NdpStatus::Rejected {
                    self.sessions[idx] = None;
                    return Ok(NdpEvent::Rejected {
                        initiator_ndi: attr.initiator_ndi,
                        ndp_id: attr.ndp_id,
                    });
                }
                session.responder_ndi = attr.responder_ndi.or(session.responder_ndi);
                session.last_activity_ms = now_ms;
                if attr.status == NdpStatus::Accepted
                    && (attr.ndp_control & NdpAttr::CTRL_CONFIRM_REQUIRED) == 0
                {
                    session.state = NdpState::Active;
                    Ok(NdpEvent::Activated {
                        initiator_ndi: attr.initiator_ndi,
                        ndp_id: attr.ndp_id,
                    })
                } else {
                    session.state = NdpState::Responded;
                    Ok(NdpEvent::Responded {
                        initiator_ndi: attr.initiator_ndi,
                        ndp_id: attr.ndp_id,
                    })
                }
            }
            NdpType::Confirm => {
                let idx = self.find_index(attr.initiator_ndi, attr.ndp_id)?;
                let session = self.sessions[idx].as_mut().ok_or(NanError::NotFound)?;
                if session.state != NdpState::Responded && session.state != NdpState::Requested {
                    return Err(NanError::InvalidNdpState);
                }
                if attr.status == NdpStatus::Rejected {
                    self.sessions[idx] = None;
                    return Ok(NdpEvent::Rejected {
                        initiator_ndi: attr.initiator_ndi,
                        ndp_id: attr.ndp_id,
                    });
                }
                session.last_activity_ms = now_ms;
                if attr.status == NdpStatus::Accepted {
                    session.state = NdpState::Active;
                    Ok(NdpEvent::Activated {
                        initiator_ndi: attr.initiator_ndi,
                        ndp_id: attr.ndp_id,
                    })
                } else {
                    session.state = NdpState::Confirmed;
                    Ok(NdpEvent::Confirmed {
                        initiator_ndi: attr.initiator_ndi,
                        ndp_id: attr.ndp_id,
                    })
                }
            }
            NdpType::SecurityInstall => {
                let idx = self.find_index(attr.initiator_ndi, attr.ndp_id)?;
                let session = self.sessions[idx].as_mut().ok_or(NanError::NotFound)?;
                if session.state != NdpState::Confirmed && session.state != NdpState::Responded {
                    return Err(NanError::InvalidNdpState);
                }
                session.last_activity_ms = now_ms;
                if attr.status == NdpStatus::Rejected {
                    self.sessions[idx] = None;
                    return Ok(NdpEvent::Rejected {
                        initiator_ndi: attr.initiator_ndi,
                        ndp_id: attr.ndp_id,
                    });
                }
                session.state = NdpState::Active;
                Ok(NdpEvent::Activated {
                    initiator_ndi: attr.initiator_ndi,
                    ndp_id: attr.ndp_id,
                })
            }
            NdpType::Terminate => {
                let idx = self.find_index(attr.initiator_ndi, attr.ndp_id)?;
                self.sessions[idx] = None;
                Ok(NdpEvent::Terminated {
                    initiator_ndi: attr.initiator_ndi,
                    ndp_id: attr.ndp_id,
                })
            }
        }
    }

    /// Remove a session explicitly.
    pub fn terminate(&mut self, initiator_ndi: [u8; 6], ndp_id: u8) -> Result<(), NanError> {
        let idx = self.find_index(initiator_ndi, ndp_id)?;
        self.sessions[idx] = None;
        Ok(())
    }

    /// Remove all sessions whose idle time exceeds their TTL.
    ///
    /// Returns the number of expired sessions removed.
    pub fn expire(&mut self, now_ms: u64) -> usize {
        let mut removed = 0usize;
        for slot in self.sessions.iter_mut() {
            if let Some(s) = slot {
                if now_ms.saturating_sub(s.last_activity_ms) >= s.ttl_ms {
                    *slot = None;
                    removed += 1;
                }
            }
        }
        removed
    }

    fn find_index(&self, initiator_ndi: [u8; 6], ndp_id: u8) -> Result<usize, NanError> {
        self.sessions
            .iter()
            .position(|s| {
                matches!(s, Some(sess) if sess.initiator_ndi == initiator_ndi && sess.ndp_id == ndp_id)
            })
            .ok_or(NanError::NotFound)
    }
}

impl<const MAX_SESSIONS: usize> Default for NdpTable<MAX_SESSIONS> {
    fn default() -> Self {
        Self::new()
    }
}
