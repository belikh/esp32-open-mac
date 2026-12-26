//! Initiator/Responder DPP onboarding state machine decoupled via [`DppCrypto`].

use crate::attr::{
    encode_attr, encode_channel_attr, encode_group_attr, encode_status_attr, encode_u8_attr,
    AttrIter, DppAttr, DppCapabilities, DppChannel, DppStatus, DPP_ATTR_I_AUTH_TAG,
    DPP_ATTR_I_BOOTSTRAP_KEY_HASH, DPP_ATTR_I_CAPABILITIES, DPP_ATTR_I_NONCE,
    DPP_ATTR_I_PROTOCOL_KEY, DPP_ATTR_R_AUTH_TAG, DPP_ATTR_R_BOOTSTRAP_KEY_HASH,
    DPP_ATTR_R_CAPABILITIES, DPP_ATTR_R_NONCE, DPP_ATTR_R_PROTOCOL_KEY, DPP_ATTR_STATUS,
    DPP_ATTR_WRAPPED_DATA,
};
use crate::frame::{encode_dpp_action, parse_dpp_action, DppCryptoSuite, DppFrameType};
use crate::DppError;

/// Length of a SHA-256 bootstrapping key hash in bytes.
pub const DPP_BOOTSTRAP_HASH_LEN: usize = 32;
/// Length of a DPP nonce in bytes (128 bits for P-256 / AES-128-SIV).
pub const DPP_NONCE_LEN: usize = 16;
/// Length of a DPP authentication tag in bytes.
pub const DPP_AUTH_TAG_LEN: usize = 32;
/// Maximum raw protocol public key length stored inline in the FSM.
pub const DPP_MAX_PROTO_KEY_LEN: usize = 133;
/// Maximum ECDH shared secret length stored inline in the FSM.
pub const DPP_MAX_SHARED_SECRET_LEN: usize = 66;

/// Cryptographic backend trait decoupling the DPP FSM from concrete primitives.
///
/// Implement this trait with P-256/ECDH/SHA-256/AES-SIV (hardware or software)
/// to drive full Easy Connect onboarding without adding dependencies to this crate.
pub trait DppCrypto {
    /// Error type returned by the cryptographic backend.
    type Error;

    /// Hash a bootstrapping public key into a 32-byte digest.
    fn hash_bootstrap_key(
        &mut self,
        pub_key: &[u8],
        out: &mut [u8; DPP_BOOTSTRAP_HASH_LEN],
    ) -> Result<(), Self::Error>;

    /// Generate a cryptographically random nonce filling `out`.
    fn generate_nonce(&mut self, out: &mut [u8]) -> Result<(), Self::Error>;

    /// Generate an ephemeral protocol keypair and write its public key into `pub_out`.
    fn generate_protocol_key(&mut self, pub_out: &mut [u8]) -> Result<usize, Self::Error>;

    /// Derive an ECDH shared secret from `peer_pub` into `secret_out`.
    fn derive_shared_secret(
        &mut self,
        peer_pub: &[u8],
        secret_out: &mut [u8],
    ) -> Result<usize, Self::Error>;

    /// Wrap (AEAD encrypt and authenticate) `plaintext` with `aad` into `out`.
    fn wrap(
        &mut self,
        key: &[u8],
        aad: &[u8],
        plaintext: &[u8],
        out: &mut [u8],
    ) -> Result<usize, Self::Error>;

    /// Unwrap (AEAD verify and decrypt) `ciphertext` with `aad` into `out`.
    fn unwrap(
        &mut self,
        key: &[u8],
        aad: &[u8],
        ciphertext: &[u8],
        out: &mut [u8],
    ) -> Result<usize, Self::Error>;

    /// Compute an authentication tag over `data` using `key` into `out`.
    fn compute_auth_tag(
        &mut self,
        key: &[u8],
        data: &[u8],
        out: &mut [u8],
    ) -> Result<usize, Self::Error>;

    /// Verify two authentication tags in constant time.
    fn verify_auth_tag(&self, expected: &[u8], received: &[u8]) -> bool;
}

/// Local role in a DPP authentication exchange.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DppRole {
    Initiator,
    Responder,
}

/// Lifecycle state of the DPP onboarding FSM.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DppState {
    Idle,
    AuthRequestSent,
    AuthRequestReceived,
    AuthResponseSent,
    Authenticated,
    Configured,
    Failed(DppStatus),
}

/// Static configuration for creating a [`DppFsm`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DppFsmConfig {
    pub role: DppRole,
    pub crypto_suite: DppCryptoSuite,
    pub capabilities: DppCapabilities,
    pub local_bootstrap_hash: [u8; DPP_BOOTSTRAP_HASH_LEN],
    pub peer_bootstrap_hash: Option<[u8; DPP_BOOTSTRAP_HASH_LEN]>,
    pub channel: Option<DppChannel>,
}

/// Allocation-free Initiator/Responder DPP onboarding state machine.
#[derive(Clone, Debug)]
pub struct DppFsm {
    role: DppRole,
    state: DppState,
    crypto_suite: DppCryptoSuite,
    group: u16,
    capabilities: DppCapabilities,
    peer_capabilities: Option<DppCapabilities>,
    local_bootstrap_hash: [u8; DPP_BOOTSTRAP_HASH_LEN],
    peer_bootstrap_hash: Option<[u8; DPP_BOOTSTRAP_HASH_LEN]>,
    channel: Option<DppChannel>,
    i_nonce: [u8; DPP_NONCE_LEN],
    r_nonce: [u8; DPP_NONCE_LEN],
    i_proto_key: [u8; DPP_MAX_PROTO_KEY_LEN],
    i_proto_key_len: usize,
    r_proto_key: [u8; DPP_MAX_PROTO_KEY_LEN],
    r_proto_key_len: usize,
    shared_secret: [u8; DPP_MAX_SHARED_SECRET_LEN],
    shared_secret_len: usize,
    i_auth_tag: [u8; DPP_AUTH_TAG_LEN],
    i_auth_tag_len: usize,
    r_auth_tag: [u8; DPP_AUTH_TAG_LEN],
    r_auth_tag_len: usize,
}

impl DppFsm {
    /// Construct a new FSM in the [`DppState::Idle`] state.
    pub const fn new(cfg: DppFsmConfig) -> Self {
        Self {
            role: cfg.role,
            state: DppState::Idle,
            crypto_suite: cfg.crypto_suite,
            group: cfg.crypto_suite.finite_cyclic_group(),
            capabilities: cfg.capabilities,
            peer_capabilities: None,
            local_bootstrap_hash: cfg.local_bootstrap_hash,
            peer_bootstrap_hash: cfg.peer_bootstrap_hash,
            channel: cfg.channel,
            i_nonce: [0u8; DPP_NONCE_LEN],
            r_nonce: [0u8; DPP_NONCE_LEN],
            i_proto_key: [0u8; DPP_MAX_PROTO_KEY_LEN],
            i_proto_key_len: 0,
            r_proto_key: [0u8; DPP_MAX_PROTO_KEY_LEN],
            r_proto_key_len: 0,
            shared_secret: [0u8; DPP_MAX_SHARED_SECRET_LEN],
            shared_secret_len: 0,
            i_auth_tag: [0u8; DPP_AUTH_TAG_LEN],
            i_auth_tag_len: 0,
            r_auth_tag: [0u8; DPP_AUTH_TAG_LEN],
            r_auth_tag_len: 0,
        }
    }

    /// Return the current FSM state.
    pub const fn state(&self) -> DppState {
        self.state
    }

    /// Return the FSM role.
    pub const fn role(&self) -> DppRole {
        self.role
    }

    /// Return the peer capabilities once learned during authentication.
    pub const fn peer_capabilities(&self) -> Option<DppCapabilities> {
        self.peer_capabilities
    }

    /// Transition to [`DppState::Failed`] with the given status code.
    pub fn fail(&mut self, status: DppStatus) {
        self.state = DppState::Failed(status);
    }

    /// Clear ephemeral state and return to [`DppState::Idle`].
    pub fn reset(&mut self) {
        self.state = DppState::Idle;
        self.peer_capabilities = None;
        self.i_nonce.fill(0);
        self.r_nonce.fill(0);
        self.i_proto_key.fill(0);
        self.i_proto_key_len = 0;
        self.r_proto_key.fill(0);
        self.r_proto_key_len = 0;
        self.shared_secret.fill(0);
        self.shared_secret_len = 0;
        self.i_auth_tag.fill(0);
        self.i_auth_tag_len = 0;
        self.r_auth_tag.fill(0);
        self.r_auth_tag_len = 0;
    }

    /// Initiator: build a DPP Authentication Request Public Action frame into `out`.
    pub fn build_auth_request<C: DppCrypto>(
        &mut self,
        crypto: &mut C,
        out: &mut [u8],
    ) -> Result<usize, DppError> {
        if self.role != DppRole::Initiator {
            return Err(DppError::InvalidRole);
        }
        if self.state != DppState::Idle {
            return Err(DppError::InvalidState);
        }
        let r_hash = self
            .peer_bootstrap_hash
            .ok_or(DppError::MissingAttribute(DPP_ATTR_R_BOOTSTRAP_KEY_HASH))?;

        crypto
            .generate_nonce(&mut self.i_nonce)
            .map_err(|_| DppError::CryptoError)?;
        self.i_proto_key_len = crypto
            .generate_protocol_key(&mut self.i_proto_key)
            .map_err(|_| DppError::CryptoError)?;
        let i_proto = self
            .i_proto_key
            .get(..self.i_proto_key_len)
            .ok_or(DppError::BufferTooSmall)?;

        let mut attrs_buf = [0u8; 256];
        let mut off = 0usize;
        off += encode_attr(DPP_ATTR_R_BOOTSTRAP_KEY_HASH, &r_hash, slice_from_mut(&mut attrs_buf, off)?)?;
        off += encode_attr(
            DPP_ATTR_I_BOOTSTRAP_KEY_HASH,
            &self.local_bootstrap_hash,
            slice_from_mut(&mut attrs_buf, off)?,
        )?;
        off += encode_attr(DPP_ATTR_I_PROTOCOL_KEY, i_proto, slice_from_mut(&mut attrs_buf, off)?)?;
        off += encode_group_attr(self.group, slice_from_mut(&mut attrs_buf, off)?)?;
        off += encode_attr(DPP_ATTR_I_NONCE, &self.i_nonce, slice_from_mut(&mut attrs_buf, off)?)?;
        off += encode_u8_attr(
            DPP_ATTR_I_CAPABILITIES,
            self.capabilities.raw(),
            slice_from_mut(&mut attrs_buf, off)?,
        )?;
        if let Some(ch) = self.channel {
            off += encode_channel_attr(ch, slice_from_mut(&mut attrs_buf, off)?)?;
        }

        let attrs = attrs_buf.get(..off).ok_or(DppError::BufferTooSmall)?;
        let written = encode_dpp_action(
            self.crypto_suite,
            DppFrameType::AuthRequest,
            attrs,
            out,
        )?;
        self.state = DppState::AuthRequestSent;
        Ok(written)
    }

    /// Responder: parse and validate an incoming DPP Authentication Request.
    pub fn handle_auth_request<C: DppCrypto>(
        &mut self,
        crypto: &mut C,
        frame_bytes: &[u8],
    ) -> Result<(), DppError> {
        if self.role != DppRole::Responder {
            return Err(DppError::InvalidRole);
        }
        if self.state != DppState::Idle {
            return Err(DppError::InvalidState);
        }
        let frame = parse_dpp_action(frame_bytes)?;
        if frame.frame_type != DppFrameType::AuthRequest {
            return Err(DppError::InvalidFrameType(frame.frame_type.as_u8()));
        }

        let mut r_hash = None;
        let mut i_hash = None;
        let mut i_proto = None;
        let mut i_nonce = None;
        let mut i_caps = None;
        let mut group = None;

        for item in AttrIter::new(frame.attrs) {
            match item? {
                DppAttr::ResponderBootstrapKeyHash(v) => r_hash = Some(v),
                DppAttr::InitiatorBootstrapKeyHash(v) => i_hash = Some(v),
                DppAttr::InitiatorProtocolKey(v) => i_proto = Some(v),
                DppAttr::InitiatorNonce(v) => i_nonce = Some(v),
                DppAttr::InitiatorCapabilities(c) => i_caps = Some(c),
                DppAttr::FiniteCyclicGroup(g) => group = Some(g),
                _ => {}
            }
        }

        let r_hash = r_hash.ok_or(DppError::MissingAttribute(DPP_ATTR_R_BOOTSTRAP_KEY_HASH))?;
        if r_hash != self.local_bootstrap_hash {
            self.fail(DppStatus::NoMatch);
            return Err(DppError::BootstrapKeyMismatch);
        }
        if let Some(g) = group {
            if g != self.group {
                self.fail(DppStatus::BadGroup);
                return Err(DppError::InvalidAttributeValue {
                    id: crate::attr::DPP_ATTR_FINITE_CYCLIC_GROUP,
                });
            }
        }

        let i_hash = i_hash.ok_or(DppError::MissingAttribute(DPP_ATTR_I_BOOTSTRAP_KEY_HASH))?;
        if i_hash.len() != DPP_BOOTSTRAP_HASH_LEN {
            return Err(DppError::InvalidAttributeLength {
                id: DPP_ATTR_I_BOOTSTRAP_KEY_HASH,
                len: u16::try_from(i_hash.len()).unwrap_or(u16::MAX),
            });
        }
        let mut peer_hash = [0u8; DPP_BOOTSTRAP_HASH_LEN];
        peer_hash.copy_from_slice(i_hash);
        self.peer_bootstrap_hash = Some(peer_hash);

        let i_proto = i_proto.ok_or(DppError::MissingAttribute(DPP_ATTR_I_PROTOCOL_KEY))?;
        if i_proto.is_empty() || i_proto.len() > DPP_MAX_PROTO_KEY_LEN {
            return Err(DppError::InvalidAttributeLength {
                id: DPP_ATTR_I_PROTOCOL_KEY,
                len: u16::try_from(i_proto.len()).unwrap_or(u16::MAX),
            });
        }
        let dst = self
            .i_proto_key
            .get_mut(..i_proto.len())
            .ok_or(DppError::BufferTooSmall)?;
        dst.copy_from_slice(i_proto);
        self.i_proto_key_len = i_proto.len();

        let i_nonce = i_nonce.ok_or(DppError::MissingAttribute(DPP_ATTR_I_NONCE))?;
        if i_nonce.len() != DPP_NONCE_LEN {
            return Err(DppError::InvalidAttributeLength {
                id: DPP_ATTR_I_NONCE,
                len: u16::try_from(i_nonce.len()).unwrap_or(u16::MAX),
            });
        }
        self.i_nonce.copy_from_slice(i_nonce);

        self.peer_capabilities = Some(i_caps.ok_or(DppError::MissingAttribute(DPP_ATTR_I_CAPABILITIES))?);

        self.shared_secret_len = crypto
            .derive_shared_secret(i_proto, &mut self.shared_secret)
            .map_err(|_| DppError::CryptoError)?;

        self.state = DppState::AuthRequestReceived;
        Ok(())
    }

    /// Responder: build a DPP Authentication Response Public Action frame into `out`.
    pub fn build_auth_response<C: DppCrypto>(
        &mut self,
        crypto: &mut C,
        out: &mut [u8],
    ) -> Result<usize, DppError> {
        if self.role != DppRole::Responder {
            return Err(DppError::InvalidRole);
        }
        if self.state != DppState::AuthRequestReceived {
            return Err(DppError::InvalidState);
        }
        let i_hash = self
            .peer_bootstrap_hash
            .ok_or(DppError::MissingAttribute(DPP_ATTR_I_BOOTSTRAP_KEY_HASH))?;

        crypto
            .generate_nonce(&mut self.r_nonce)
            .map_err(|_| DppError::CryptoError)?;
        self.r_proto_key_len = crypto
            .generate_protocol_key(&mut self.r_proto_key)
            .map_err(|_| DppError::CryptoError)?;
        let r_proto = self
            .r_proto_key
            .get(..self.r_proto_key_len)
            .ok_or(DppError::BufferTooSmall)?;
        let secret = self
            .shared_secret
            .get(..self.shared_secret_len)
            .ok_or(DppError::BufferTooSmall)?;

        self.r_auth_tag_len = crypto
            .compute_auth_tag(secret, &self.i_nonce, &mut self.r_auth_tag)
            .map_err(|_| DppError::CryptoError)?;
        let r_tag = self
            .r_auth_tag
            .get(..self.r_auth_tag_len)
            .ok_or(DppError::BufferTooSmall)?;

        let mut attrs_buf = [0u8; 320];
        let mut off = 0usize;
        off += encode_status_attr(DppStatus::Ok, slice_from_mut(&mut attrs_buf, off)?)?;
        off += encode_attr(
            DPP_ATTR_R_BOOTSTRAP_KEY_HASH,
            &self.local_bootstrap_hash,
            slice_from_mut(&mut attrs_buf, off)?,
        )?;
        off += encode_attr(DPP_ATTR_I_BOOTSTRAP_KEY_HASH, &i_hash, slice_from_mut(&mut attrs_buf, off)?)?;
        off += encode_attr(DPP_ATTR_R_PROTOCOL_KEY, r_proto, slice_from_mut(&mut attrs_buf, off)?)?;
        off += encode_attr(DPP_ATTR_R_NONCE, &self.r_nonce, slice_from_mut(&mut attrs_buf, off)?)?;
        off += encode_u8_attr(
            DPP_ATTR_R_CAPABILITIES,
            self.capabilities.raw(),
            slice_from_mut(&mut attrs_buf, off)?,
        )?;
        off += encode_attr(DPP_ATTR_R_AUTH_TAG, r_tag, slice_from_mut(&mut attrs_buf, off)?)?;

        let attrs = attrs_buf.get(..off).ok_or(DppError::BufferTooSmall)?;
        let written = encode_dpp_action(
            self.crypto_suite,
            DppFrameType::AuthResponse,
            attrs,
            out,
        )?;
        self.state = DppState::AuthResponseSent;
        Ok(written)
    }

    /// Initiator: parse and authenticate an incoming DPP Authentication Response.
    pub fn handle_auth_response<C: DppCrypto>(
        &mut self,
        crypto: &mut C,
        frame_bytes: &[u8],
    ) -> Result<(), DppError> {
        if self.role != DppRole::Initiator {
            return Err(DppError::InvalidRole);
        }
        if self.state != DppState::AuthRequestSent {
            return Err(DppError::InvalidState);
        }
        let frame = parse_dpp_action(frame_bytes)?;
        if frame.frame_type != DppFrameType::AuthResponse {
            return Err(DppError::InvalidFrameType(frame.frame_type.as_u8()));
        }

        let mut status = None;
        let mut r_hash = None;
        let mut r_proto = None;
        let mut r_nonce = None;
        let mut r_caps = None;
        let mut r_tag = None;

        for item in AttrIter::new(frame.attrs) {
            match item? {
                DppAttr::Status(s) => status = Some(s),
                DppAttr::ResponderBootstrapKeyHash(v) => r_hash = Some(v),
                DppAttr::ResponderProtocolKey(v) => r_proto = Some(v),
                DppAttr::ResponderNonce(v) => r_nonce = Some(v),
                DppAttr::ResponderCapabilities(c) => r_caps = Some(c),
                DppAttr::ResponderAuthTag(v) => r_tag = Some(v),
                _ => {}
            }
        }

        let status = status.ok_or(DppError::MissingAttribute(DPP_ATTR_STATUS))?;
        if status != DppStatus::Ok {
            self.fail(status);
            return Err(DppError::PeerStatus(status));
        }

        let expected_r_hash = self
            .peer_bootstrap_hash
            .ok_or(DppError::MissingAttribute(DPP_ATTR_R_BOOTSTRAP_KEY_HASH))?;
        let r_hash = r_hash.ok_or(DppError::MissingAttribute(DPP_ATTR_R_BOOTSTRAP_KEY_HASH))?;
        if r_hash.len() != DPP_BOOTSTRAP_HASH_LEN {
            return Err(DppError::InvalidAttributeLength {
                id: DPP_ATTR_R_BOOTSTRAP_KEY_HASH,
                len: u16::try_from(r_hash.len()).unwrap_or(u16::MAX),
            });
        }
        if r_hash != expected_r_hash {
            self.fail(DppStatus::NoMatch);
            return Err(DppError::BootstrapKeyMismatch);
        }

        let r_proto = r_proto.ok_or(DppError::MissingAttribute(DPP_ATTR_R_PROTOCOL_KEY))?;
        if r_proto.is_empty() || r_proto.len() > DPP_MAX_PROTO_KEY_LEN {
            return Err(DppError::InvalidAttributeLength {
                id: DPP_ATTR_R_PROTOCOL_KEY,
                len: u16::try_from(r_proto.len()).unwrap_or(u16::MAX),
            });
        }
        let dst = self
            .r_proto_key
            .get_mut(..r_proto.len())
            .ok_or(DppError::BufferTooSmall)?;
        dst.copy_from_slice(r_proto);
        self.r_proto_key_len = r_proto.len();

        let r_nonce = r_nonce.ok_or(DppError::MissingAttribute(DPP_ATTR_R_NONCE))?;
        if r_nonce.len() != DPP_NONCE_LEN {
            return Err(DppError::InvalidAttributeLength {
                id: DPP_ATTR_R_NONCE,
                len: u16::try_from(r_nonce.len()).unwrap_or(u16::MAX),
            });
        }
        self.r_nonce.copy_from_slice(r_nonce);

        self.peer_capabilities = Some(r_caps.ok_or(DppError::MissingAttribute(DPP_ATTR_R_CAPABILITIES))?);

        let r_tag = r_tag.ok_or(DppError::MissingAttribute(DPP_ATTR_R_AUTH_TAG))?;
        self.shared_secret_len = crypto
            .derive_shared_secret(r_proto, &mut self.shared_secret)
            .map_err(|_| DppError::CryptoError)?;
        let secret = self
            .shared_secret
            .get(..self.shared_secret_len)
            .ok_or(DppError::BufferTooSmall)?;

        let mut expected = [0u8; DPP_AUTH_TAG_LEN];
        let expected_len = crypto
            .compute_auth_tag(secret, &self.i_nonce, &mut expected)
            .map_err(|_| DppError::CryptoError)?;
        let expected_slice = expected.get(..expected_len).ok_or(DppError::BufferTooSmall)?;

        if !crypto.verify_auth_tag(expected_slice, r_tag) {
            self.fail(DppStatus::AuthFailure);
            return Err(DppError::AuthFailure);
        }

        self.state = DppState::Authenticated;
        Ok(())
    }

    /// Initiator: build a DPP Authentication Confirm Public Action frame into `out`.
    pub fn build_auth_confirm<C: DppCrypto>(
        &mut self,
        crypto: &mut C,
        out: &mut [u8],
    ) -> Result<usize, DppError> {
        if self.role != DppRole::Initiator {
            return Err(DppError::InvalidRole);
        }
        if self.state != DppState::Authenticated {
            return Err(DppError::InvalidState);
        }
        let r_hash = self
            .peer_bootstrap_hash
            .ok_or(DppError::MissingAttribute(DPP_ATTR_R_BOOTSTRAP_KEY_HASH))?;
        let secret = self
            .shared_secret
            .get(..self.shared_secret_len)
            .ok_or(DppError::BufferTooSmall)?;

        self.i_auth_tag_len = crypto
            .compute_auth_tag(secret, &self.r_nonce, &mut self.i_auth_tag)
            .map_err(|_| DppError::CryptoError)?;
        let i_tag = self
            .i_auth_tag
            .get(..self.i_auth_tag_len)
            .ok_or(DppError::BufferTooSmall)?;

        let mut attrs_buf = [0u8; 160];
        let mut off = 0usize;
        off += encode_status_attr(DppStatus::Ok, slice_from_mut(&mut attrs_buf, off)?)?;
        off += encode_attr(DPP_ATTR_R_BOOTSTRAP_KEY_HASH, &r_hash, slice_from_mut(&mut attrs_buf, off)?)?;
        off += encode_attr(
            DPP_ATTR_I_BOOTSTRAP_KEY_HASH,
            &self.local_bootstrap_hash,
            slice_from_mut(&mut attrs_buf, off)?,
        )?;
        off += encode_attr(DPP_ATTR_I_AUTH_TAG, i_tag, slice_from_mut(&mut attrs_buf, off)?)?;

        let attrs = attrs_buf.get(..off).ok_or(DppError::BufferTooSmall)?;
        encode_dpp_action(
            self.crypto_suite,
            DppFrameType::AuthConfirm,
            attrs,
            out,
        )
    }

    /// Responder: parse and verify an incoming DPP Authentication Confirm.
    pub fn handle_auth_confirm<C: DppCrypto>(
        &mut self,
        crypto: &mut C,
        frame_bytes: &[u8],
    ) -> Result<(), DppError> {
        if self.role != DppRole::Responder {
            return Err(DppError::InvalidRole);
        }
        if self.state != DppState::AuthResponseSent {
            return Err(DppError::InvalidState);
        }
        let frame = parse_dpp_action(frame_bytes)?;
        if frame.frame_type != DppFrameType::AuthConfirm {
            return Err(DppError::InvalidFrameType(frame.frame_type.as_u8()));
        }

        let mut status = None;
        let mut i_tag = None;

        for item in AttrIter::new(frame.attrs) {
            match item? {
                DppAttr::Status(s) => status = Some(s),
                DppAttr::InitiatorAuthTag(v) => i_tag = Some(v),
                _ => {}
            }
        }

        let status = status.ok_or(DppError::MissingAttribute(DPP_ATTR_STATUS))?;
        if status != DppStatus::Ok {
            self.fail(status);
            return Err(DppError::PeerStatus(status));
        }
        let i_tag = i_tag.ok_or(DppError::MissingAttribute(DPP_ATTR_I_AUTH_TAG))?;

        let secret = self
            .shared_secret
            .get(..self.shared_secret_len)
            .ok_or(DppError::BufferTooSmall)?;
        let mut expected = [0u8; DPP_AUTH_TAG_LEN];
        let expected_len = crypto
            .compute_auth_tag(secret, &self.r_nonce, &mut expected)
            .map_err(|_| DppError::CryptoError)?;
        let expected_slice = expected.get(..expected_len).ok_or(DppError::BufferTooSmall)?;

        if !crypto.verify_auth_tag(expected_slice, i_tag) {
            self.fail(DppStatus::AuthFailure);
            return Err(DppError::AuthFailure);
        }

        self.state = DppState::Authenticated;
        Ok(())
    }

    /// Build a DPP Configuration Result frame carrying `status` wrapped via [`DppCrypto::wrap`].
    pub fn build_config_result<C: DppCrypto>(
        &mut self,
        crypto: &mut C,
        status: DppStatus,
        out: &mut [u8],
    ) -> Result<usize, DppError> {
        if self.state != DppState::Authenticated {
            return Err(DppError::InvalidState);
        }
        let secret = self
            .shared_secret
            .get(..self.shared_secret_len)
            .ok_or(DppError::BufferTooSmall)?;
        let mut plain = [0u8; 8];
        let plain_len = encode_status_attr(status, &mut plain)?;
        let plain_slice = plain.get(..plain_len).ok_or(DppError::BufferTooSmall)?;

        let mut wrapped = [0u8; 64];
        let wrapped_len = crypto
            .wrap(secret, &[], plain_slice, &mut wrapped)
            .map_err(|_| DppError::CryptoError)?;
        let wrapped_slice = wrapped.get(..wrapped_len).ok_or(DppError::BufferTooSmall)?;

        let mut attrs_buf = [0u8; 80];
        let attr_len = encode_attr(DPP_ATTR_WRAPPED_DATA, wrapped_slice, &mut attrs_buf)?;
        let attrs = attrs_buf.get(..attr_len).ok_or(DppError::BufferTooSmall)?;

        let written = encode_dpp_action(
            self.crypto_suite,
            DppFrameType::ConfigResult,
            attrs,
            out,
        )?;
        if status == DppStatus::Ok {
            self.state = DppState::Configured;
        } else {
            self.fail(status);
        }
        Ok(written)
    }

    /// Parse and unwrap a DPP Configuration Result frame.
    pub fn handle_config_result<C: DppCrypto>(
        &mut self,
        crypto: &mut C,
        frame_bytes: &[u8],
    ) -> Result<DppStatus, DppError> {
        if self.state != DppState::Authenticated {
            return Err(DppError::InvalidState);
        }
        let frame = parse_dpp_action(frame_bytes)?;
        if frame.frame_type != DppFrameType::ConfigResult {
            return Err(DppError::InvalidFrameType(frame.frame_type.as_u8()));
        }

        let mut wrapped = None;
        for item in AttrIter::new(frame.attrs) {
            if let DppAttr::WrappedData(v) = item? {
                wrapped = Some(v);
            }
        }
        let wrapped = wrapped.ok_or(DppError::MissingAttribute(DPP_ATTR_WRAPPED_DATA))?;

        let secret = self
            .shared_secret
            .get(..self.shared_secret_len)
            .ok_or(DppError::BufferTooSmall)?;
        let mut plain = [0u8; 64];
        let plain_len = crypto
            .unwrap(secret, &[], wrapped, &mut plain)
            .map_err(|_| DppError::CryptoError)?;
        let plain_slice = plain.get(..plain_len).ok_or(DppError::Truncated)?;

        let mut status = None;
        for item in AttrIter::new(plain_slice) {
            if let DppAttr::Status(s) = item? {
                status = Some(s);
            }
        }
        let status = status.ok_or(DppError::MissingAttribute(DPP_ATTR_STATUS))?;
        if status == DppStatus::Ok {
            self.state = DppState::Configured;
        } else {
            self.fail(status);
        }
        Ok(status)
    }

    /// Build a DPP Presence Announcement frame advertising this device's bootstrapping key hash.
    pub fn build_presence_announcement(&self, out: &mut [u8]) -> Result<usize, DppError> {
        let mut attrs = [0u8; DPP_BOOTSTRAP_HASH_LEN + 8];
        let n = encode_attr(
            DPP_ATTR_R_BOOTSTRAP_KEY_HASH,
            &self.local_bootstrap_hash,
            &mut attrs,
        )?;
        let slice = attrs.get(..n).ok_or(DppError::BufferTooSmall)?;
        encode_dpp_action(
            self.crypto_suite,
            DppFrameType::PresenceAnnouncement,
            slice,
            out,
        )
    }
}

fn slice_from_mut(buf: &mut [u8], start: usize) -> Result<&mut [u8], DppError> {
    buf.get_mut(start..).ok_or(DppError::BufferTooSmall)
}
