use crate::attrs::{
    ChannelList, GroupId, GroupOwnerIntent, OperatingChannel, P2pConfigTimeout, P2pStatus,
};
use crate::P2pError;

/// Resolved role after GO Negotiation completes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum P2pRole {
    GroupOwner,
    Client,
}

/// Local configuration for a GO Negotiation exchange.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GoNegConfig {
    pub local_device_addr: [u8; 6],
    pub local_intended_addr: [u8; 6],
    pub go_intent: GroupOwnerIntent,
    pub config_timeout: P2pConfigTimeout,
    pub operating_channel: OperatingChannel,
    pub channel_list: ChannelList,
    pub group_id: Option<GroupId>,
    /// Transaction timeout in milliseconds.
    pub timeout_ms: u64,
}

/// Current state of the GO Negotiation FSM.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GoNegState {
    Idle,
    RequestSent {
        peer_addr: [u8; 6],
        dialog_token: u8,
        local_intent: GroupOwnerIntent,
        started_ms: u64,
    },
    ResponseSent {
        peer_addr: [u8; 6],
        dialog_token: u8,
        role: P2pRole,
        operating_channel: OperatingChannel,
        peer_intended_addr: [u8; 6],
        group_id: Option<GroupId>,
        started_ms: u64,
    },
    Confirmed {
        peer_addr: [u8; 6],
        role: P2pRole,
        operating_channel: OperatingChannel,
        peer_intended_addr: [u8; 6],
        group_id: Option<GroupId>,
    },
    Failed {
        status: P2pStatus,
        minor_reason: u8,
    },
}

/// Events produced by the GO Negotiation FSM.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GoNegEvent {
    SendRequest {
        dialog_token: u8,
    },
    SendResponse {
        dialog_token: u8,
        status: P2pStatus,
        role: Option<P2pRole>,
        operating_channel: Option<OperatingChannel>,
    },
    SendConfirmation {
        dialog_token: u8,
        status: P2pStatus,
        role: Option<P2pRole>,
        operating_channel: Option<OperatingChannel>,
    },
    Completed {
        role: P2pRole,
        operating_channel: OperatingChannel,
        peer_intended_addr: [u8; 6],
        group_id: Option<GroupId>,
    },
    Failed {
        status: P2pStatus,
        minor_reason: u8,
    },
}

/// Resolve our local P2P role from local and peer Group Owner Intent values.
///
/// - If both intents are `15`, returns `Err(P2pStatus::FailBothIntent15)`.
/// - Higher intent becomes Group Owner.
/// - Equal intents are broken by the tie-breaker bit; matching tie-breaker bits
///   are rejected with `Err(P2pStatus::FailInvalidParams)`.
pub fn resolve_go_role(
    local_intent: GroupOwnerIntent,
    peer_intent: GroupOwnerIntent,
) -> Result<P2pRole, P2pStatus> {
    if local_intent.intent > 15 || peer_intent.intent > 15 {
        return Err(P2pStatus::FailInvalidParams);
    }
    if local_intent.intent == 15 && peer_intent.intent == 15 {
        return Err(P2pStatus::FailBothIntent15);
    }
    if local_intent.intent > peer_intent.intent {
        Ok(P2pRole::GroupOwner)
    } else if local_intent.intent < peer_intent.intent {
        Ok(P2pRole::Client)
    } else if local_intent.tie_breaker == peer_intent.tie_breaker {
        Err(P2pStatus::FailInvalidParams)
    } else if local_intent.tie_breaker {
        Ok(P2pRole::GroupOwner)
    } else {
        Ok(P2pRole::Client)
    }
}

/// Find the first common operating channel between two P2P channel lists.
pub fn select_common_channel(local: &ChannelList, peer: &ChannelList) -> Option<OperatingChannel> {
    for l_entry in local.entries() {
        for p_entry in peer.entries() {
            if l_entry.operating_class != p_entry.operating_class {
                continue;
            }
            for &ch in l_entry.channels() {
                if p_entry.channels().contains(&ch) {
                    return Some(OperatingChannel {
                        country: local.country,
                        operating_class: l_entry.operating_class,
                        channel: ch,
                    });
                }
            }
        }
    }
    None
}

/// Incoming GO Negotiation Response fields.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GoNegResponse {
    pub peer_addr: [u8; 6],
    pub dialog_token: u8,
    pub status: P2pStatus,
    pub peer_intent: GroupOwnerIntent,
    pub peer_intended_addr: [u8; 6],
    pub operating_channel: OperatingChannel,
    pub group_id: Option<GroupId>,
}

/// Clock-agnostic GO Negotiation finite state machine.
pub struct GoNegFsm {
    config: GoNegConfig,
    state: GoNegState,
}

impl GoNegFsm {
    pub fn new(config: GoNegConfig) -> Self {
        Self {
            config,
            state: GoNegState::Idle,
        }
    }

    pub fn state(&self) -> GoNegState {
        self.state
    }

    pub fn reset(&mut self) {
        self.state = GoNegState::Idle;
    }

    /// Check and apply transaction expiry. Returns `Err(P2pError::Timeout)` if expired.
    pub fn poll_timeout(&mut self, now_ms: u64) -> Result<(), P2pError> {
        let started_ms = match self.state {
            GoNegState::RequestSent { started_ms, .. }
            | GoNegState::ResponseSent { started_ms, .. } => started_ms,
            _ => return Ok(()),
        };
        if now_ms.saturating_sub(started_ms) >= self.config.timeout_ms {
            self.state = GoNegState::Failed {
                status: P2pStatus::FailPreviousProtocolError,
                minor_reason: 0,
            };
            return Err(P2pError::Timeout);
        }
        Ok(())
    }

    /// Initiate GO Negotiation as the requester.
    pub fn start_request(
        &mut self,
        peer_addr: [u8; 6],
        dialog_token: u8,
        now_ms: u64,
    ) -> Result<GoNegEvent, P2pError> {
        if !matches!(self.state, GoNegState::Idle | GoNegState::Failed { .. }) {
            return Err(P2pError::InvalidState);
        }
        self.state = GoNegState::RequestSent {
            peer_addr,
            dialog_token,
            local_intent: self.config.go_intent,
            started_ms: now_ms,
        };
        Ok(GoNegEvent::SendRequest { dialog_token })
    }

    /// Handle an incoming GO Negotiation Request as the responder.
    pub fn on_rx_request(
        &mut self,
        peer_addr: [u8; 6],
        dialog_token: u8,
        peer_intent: GroupOwnerIntent,
        peer_intended_addr: [u8; 6],
        peer_channels: &ChannelList,
        now_ms: u64,
    ) -> Result<GoNegEvent, P2pError> {
        if !matches!(self.state, GoNegState::Idle | GoNegState::Failed { .. }) {
            return Err(P2pError::InvalidState);
        }
        // Per Wi-Fi P2P spec, responder flips the requester's tie-breaker bit when intents match.
        let mut local_intent = self.config.go_intent;
        if local_intent.intent == peer_intent.intent {
            local_intent.tie_breaker = !peer_intent.tie_breaker;
        }
        let role = match resolve_go_role(local_intent, peer_intent) {
            Ok(r) => r,
            Err(status) => {
                self.state = GoNegState::Failed {
                    status,
                    minor_reason: 0,
                };
                return Ok(GoNegEvent::SendResponse {
                    dialog_token,
                    status,
                    role: None,
                    operating_channel: None,
                });
            }
        };
        let operating_channel = match select_common_channel(&self.config.channel_list, peer_channels)
        {
            Some(ch) => ch,
            None => {
                let status = P2pStatus::FailNoCommonChannels;
                self.state = GoNegState::Failed {
                    status,
                    minor_reason: 0,
                };
                return Ok(GoNegEvent::SendResponse {
                    dialog_token,
                    status,
                    role: None,
                    operating_channel: None,
                });
            }
        };
        let group_id = if role == P2pRole::GroupOwner {
            self.config.group_id
        } else {
            None
        };
        self.state = GoNegState::ResponseSent {
            peer_addr,
            dialog_token,
            role,
            operating_channel,
            peer_intended_addr,
            group_id,
            started_ms: now_ms,
        };
        Ok(GoNegEvent::SendResponse {
            dialog_token,
            status: P2pStatus::Success,
            role: Some(role),
            operating_channel: Some(operating_channel),
        })
    }

    /// Handle an incoming GO Negotiation Response as the requester.
    pub fn on_rx_response(&mut self, resp: &GoNegResponse) -> Result<GoNegEvent, P2pError> {
        let (expected_peer, expected_token, local_intent) = match self.state {
            GoNegState::RequestSent {
                peer_addr,
                dialog_token,
                local_intent,
                ..
            } => (peer_addr, dialog_token, local_intent),
            _ => return Err(P2pError::InvalidState),
        };
        if resp.peer_addr != expected_peer {
            return Err(P2pError::InvalidState);
        }
        if resp.dialog_token != expected_token {
            return Err(P2pError::DialogTokenMismatch);
        }
        if resp.status != P2pStatus::Success {
            self.state = GoNegState::Failed {
                status: resp.status,
                minor_reason: 0,
            };
            return Ok(GoNegEvent::Failed {
                status: resp.status,
                minor_reason: 0,
            });
        }
        let role = match resolve_go_role(local_intent, resp.peer_intent) {
            Ok(r) => r,
            Err(err_status) => {
                self.state = GoNegState::Failed {
                    status: err_status,
                    minor_reason: 0,
                };
                return Ok(GoNegEvent::SendConfirmation {
                    dialog_token: resp.dialog_token,
                    status: err_status,
                    role: None,
                    operating_channel: None,
                });
            }
        };
        let resolved_gid = if role == P2pRole::GroupOwner {
            self.config.group_id
        } else {
            resp.group_id
        };
        self.state = GoNegState::Confirmed {
            peer_addr: resp.peer_addr,
            role,
            operating_channel: resp.operating_channel,
            peer_intended_addr: resp.peer_intended_addr,
            group_id: resolved_gid,
        };
        Ok(GoNegEvent::SendConfirmation {
            dialog_token: resp.dialog_token,
            status: P2pStatus::Success,
            role: Some(role),
            operating_channel: Some(resp.operating_channel),
        })
    }

    /// Handle an incoming GO Negotiation Confirmation as the responder.
    pub fn on_rx_confirmation(
        &mut self,
        peer_addr: [u8; 6],
        dialog_token: u8,
        status: P2pStatus,
        group_id: Option<GroupId>,
    ) -> Result<GoNegEvent, P2pError> {
        let (expected_peer, expected_token, role, operating_channel, peer_intended_addr, local_gid) =
            match self.state {
                GoNegState::ResponseSent {
                    peer_addr,
                    dialog_token,
                    role,
                    operating_channel,
                    peer_intended_addr,
                    group_id,
                    ..
                } => (
                    peer_addr,
                    dialog_token,
                    role,
                    operating_channel,
                    peer_intended_addr,
                    group_id,
                ),
                _ => return Err(P2pError::InvalidState),
            };
        if peer_addr != expected_peer {
            return Err(P2pError::InvalidState);
        }
        if dialog_token != expected_token {
            return Err(P2pError::DialogTokenMismatch);
        }
        if status != P2pStatus::Success {
            self.state = GoNegState::Failed {
                status,
                minor_reason: 0,
            };
            return Ok(GoNegEvent::Failed {
                status,
                minor_reason: 0,
            });
        }
        let final_gid = if role == P2pRole::GroupOwner {
            local_gid
        } else {
            group_id
        };
        self.state = GoNegState::Confirmed {
            peer_addr,
            role,
            operating_channel,
            peer_intended_addr,
            group_id: final_gid,
        };
        Ok(GoNegEvent::Completed {
            role,
            operating_channel,
            peer_intended_addr,
            group_id: final_gid,
        })
    }
}
