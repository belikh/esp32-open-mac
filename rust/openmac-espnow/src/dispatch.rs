//! Broadcast and unicast TX/RX dispatch helpers.

use crate::cipher::EspNowCipher;
use crate::frame::{encode_frame, parse_frame_into, EspNowVersion, ESPNOW_BROADCAST_MAC};
use crate::peer::PeerTable;
use crate::EspNowError;

/// Addressing mode for an ESP-NOW transmission or reception.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TxMode {
    /// Addressed to a single peer MAC.
    Unicast,
    /// Addressed to [`ESPNOW_BROADCAST_MAC`].
    Broadcast,
}

/// Policy controlling whether unicast RX frames from unregistered peers are
/// accepted as plaintext.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RxPolicy {
    /// Accept unicast frames from unknown peers as unencrypted plaintext.
    AllowUnknownUnicast,
    /// Reject unicast frames unless `src_mac` is registered in the [`PeerTable`].
    RegisteredPeersOnly,
}

/// Metadata returned when dispatching a received ESP-NOW frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RxInfo {
    /// Transmitter MAC address from the 802.11 header.
    pub src_mac: [u8; 6],
    /// Receiver MAC address from the 802.11 header.
    pub dst_mac: [u8; 6],
    /// Broadcast or unicast classification derived from `dst_mac`.
    pub mode: TxMode,
    /// Protocol version parsed from the frame's element(s).
    pub version: EspNowVersion,
    /// Whether the frame payload was decrypted using the peer's LMK.
    pub encrypted: bool,
    /// Random value from the Vendor-Specific Action header.
    pub random_value: u32,
}

/// Return `true` if `mac` is the IEEE 802.11 broadcast address.
pub const fn is_broadcast(mac: &[u8; 6]) -> bool {
    mac[0] == ESPNOW_BROADCAST_MAC[0]
        && mac[1] == ESPNOW_BROADCAST_MAC[1]
        && mac[2] == ESPNOW_BROADCAST_MAC[2]
        && mac[3] == ESPNOW_BROADCAST_MAC[3]
        && mac[4] == ESPNOW_BROADCAST_MAC[4]
        && mac[5] == ESPNOW_BROADCAST_MAC[5]
}

/// Build an encoded ESP-NOW Vendor-Specific Action frame body for transmission.
///
/// - Broadcast frames are always encoded as plaintext.
/// - Unicast frames require `dst_mac` to be registered in `peers`. If the peer
///   has `encrypt == true`, `cipher` must be `Some(...)` and is invoked with
///   the peer's LMK using `scratch` for the ciphertext.
///
/// Returns `(mode, frame_len)`.
#[allow(clippy::too_many_arguments)]
pub fn build_tx_frame<const N: usize, C: EspNowCipher>(
    peers: &PeerTable<N>,
    cipher: Option<&mut C>,
    dst_mac: &[u8; 6],
    version: EspNowVersion,
    random_value: u32,
    payload: &[u8],
    scratch: &mut [u8],
    out_frame: &mut [u8],
) -> Result<(TxMode, usize), EspNowError> {
    if is_broadcast(dst_mac) {
        let len = encode_frame(version, random_value, payload, out_frame)?;
        return Ok((TxMode::Broadcast, len));
    }

    let peer = peers.get(dst_mac).ok_or(EspNowError::PeerNotFound)?;
    if peer.encrypt {
        let c = cipher.ok_or(EspNowError::CipherRequired)?;
        let ct_len = c.encrypt(&peer.lmk, &peer.mac, payload, scratch)?;
        let ct = scratch.get(..ct_len).ok_or(EspNowError::BufferTooSmall)?;
        let len = encode_frame(version, random_value, ct, out_frame)?;
        Ok((TxMode::Unicast, len))
    } else {
        let len = encode_frame(version, random_value, payload, out_frame)?;
        Ok((TxMode::Unicast, len))
    }
}

/// Parse, reassemble, and optionally decrypt a received ESP-NOW Action frame body.
///
/// `scratch` receives the raw reassembled element payload before decryption or
/// copying into `out_payload`. Returns `(info, payload_len)`.
#[allow(clippy::too_many_arguments)]
pub fn dispatch_rx_frame<const N: usize, C: EspNowCipher>(
    peers: &PeerTable<N>,
    cipher: Option<&mut C>,
    policy: RxPolicy,
    src_mac: &[u8; 6],
    dst_mac: &[u8; 6],
    frame_body: &[u8],
    scratch: &mut [u8],
    out_payload: &mut [u8],
) -> Result<(RxInfo, usize), EspNowError> {
    let (header, version, raw_len) = parse_frame_into(frame_body, scratch)?;
    let raw_payload = scratch.get(..raw_len).ok_or(EspNowError::BufferTooSmall)?;

    if is_broadcast(dst_mac) {
        let dst = out_payload
            .get_mut(..raw_len)
            .ok_or(EspNowError::BufferTooSmall)?;
        dst.copy_from_slice(raw_payload);
        return Ok((
            RxInfo {
                src_mac: *src_mac,
                dst_mac: *dst_mac,
                mode: TxMode::Broadcast,
                version,
                encrypted: false,
                random_value: header.random_value,
            },
            raw_len,
        ));
    }

    match peers.get(src_mac) {
        Some(peer) if peer.encrypt => {
            let c = cipher.ok_or(EspNowError::CipherRequired)?;
            let pt_len = c.decrypt(&peer.lmk, &peer.mac, raw_payload, out_payload)?;
            Ok((
                RxInfo {
                    src_mac: *src_mac,
                    dst_mac: *dst_mac,
                    mode: TxMode::Unicast,
                    version,
                    encrypted: true,
                    random_value: header.random_value,
                },
                pt_len,
            ))
        }
        Some(_) => {
            let dst = out_payload
                .get_mut(..raw_len)
                .ok_or(EspNowError::BufferTooSmall)?;
            dst.copy_from_slice(raw_payload);
            Ok((
                RxInfo {
                    src_mac: *src_mac,
                    dst_mac: *dst_mac,
                    mode: TxMode::Unicast,
                    version,
                    encrypted: false,
                    random_value: header.random_value,
                },
                raw_len,
            ))
        }
        None => {
            if policy == RxPolicy::RegisteredPeersOnly {
                return Err(EspNowError::PeerNotFound);
            }
            let dst = out_payload
                .get_mut(..raw_len)
                .ok_or(EspNowError::BufferTooSmall)?;
            dst.copy_from_slice(raw_payload);
            Ok((
                RxInfo {
                    src_mac: *src_mac,
                    dst_mac: *dst_mac,
                    mode: TxMode::Unicast,
                    version,
                    encrypted: false,
                    random_value: header.random_value,
                },
                raw_len,
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cipher::NoCipher;
    use crate::frame::{ESPNOW_MAX_V2_FRAME_LEN, ESPNOW_V2_MAX_DATA_LEN};
    use crate::peer::{EspNowPeer, ESPNOW_KEY_LEN};

    /// Simple XOR + 1-byte checksum hook solely for unit-testing dispatch.
    struct XorTagCipher;

    impl EspNowCipher for XorTagCipher {
        fn overhead_bytes(&self) -> usize {
            1
        }

        fn encrypt(
            &mut self,
            lmk: &[u8; ESPNOW_KEY_LEN],
            peer_mac: &[u8; 6],
            plaintext: &[u8],
            out: &mut [u8],
        ) -> Result<usize, EspNowError> {
            let total = plaintext.len() + 1;
            let dst = out.get_mut(..total).ok_or(EspNowError::BufferTooSmall)?;
            let mut tag = peer_mac[5];
            for (i, &b) in plaintext.iter().enumerate() {
                let k = lmk[i % ESPNOW_KEY_LEN];
                dst[i] = b ^ k;
                tag ^= b;
            }
            dst[plaintext.len()] = tag;
            Ok(total)
        }

        fn decrypt(
            &mut self,
            lmk: &[u8; ESPNOW_KEY_LEN],
            peer_mac: &[u8; 6],
            ciphertext: &[u8],
            out: &mut [u8],
        ) -> Result<usize, EspNowError> {
            if ciphertext.is_empty() {
                return Err(EspNowError::CipherError);
            }
            let pt_len = ciphertext.len() - 1;
            let dst = out.get_mut(..pt_len).ok_or(EspNowError::BufferTooSmall)?;
            let mut tag = peer_mac[5];
            for (i, &b) in ciphertext[..pt_len].iter().enumerate() {
                let pt = b ^ lmk[i % ESPNOW_KEY_LEN];
                dst[i] = pt;
                tag ^= pt;
            }
            if tag != ciphertext[pt_len] {
                return Err(EspNowError::CipherError);
            }
            Ok(pt_len)
        }
    }

    const PEER_A: [u8; 6] = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
    const PEER_B: [u8; 6] = [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE];
    const LMK_A: [u8; ESPNOW_KEY_LEN] = [0x5A; ESPNOW_KEY_LEN];

    #[test]
    fn broadcast_tx_rx_plaintext() {
        let peers: PeerTable<4> = PeerTable::new();
        let mut scratch = [0u8; 256];
        let mut frame = [0u8; 300];
        let mut out = [0u8; 256];

        let (tx_mode, tx_len) = build_tx_frame::<4, NoCipher>(
            &peers,
            None,
            &ESPNOW_BROADCAST_MAC,
            EspNowVersion::V1,
            42,
            b"ping",
            &mut scratch,
            &mut frame,
        )
        .unwrap();
        assert_eq!(tx_mode, TxMode::Broadcast);

        let (info, rx_len) = dispatch_rx_frame::<4, NoCipher>(
            &peers,
            None,
            RxPolicy::RegisteredPeersOnly,
            &PEER_A,
            &ESPNOW_BROADCAST_MAC,
            &frame[..tx_len],
            &mut scratch,
            &mut out,
        )
        .unwrap();
        assert_eq!(info.mode, TxMode::Broadcast);
        assert!(!info.encrypted);
        assert_eq!(info.version, EspNowVersion::V1);
        assert_eq!(info.random_value, 42);
        assert_eq!(&out[..rx_len], b"ping");
    }

    #[test]
    fn unicast_encrypted_tx_rx_and_v2_payload() {
        let mut peers: PeerTable<4> = PeerTable::new();
        peers
            .add(EspNowPeer::new_encrypted(PEER_A, 6, LMK_A))
            .unwrap();

        let mut cipher = XorTagCipher;
        let mut scratch = [0u8; ESPNOW_V2_MAX_DATA_LEN];
        let mut frame = [0u8; ESPNOW_MAX_V2_FRAME_LEN];
        let mut out = [0u8; ESPNOW_V2_MAX_DATA_LEN];

        let payload = [0x33u8; 600];
        let (tx_mode, tx_len) = build_tx_frame(
            &peers,
            Some(&mut cipher),
            &PEER_A,
            EspNowVersion::V2,
            777,
            &payload,
            &mut scratch,
            &mut frame,
        )
        .unwrap();
        assert_eq!(tx_mode, TxMode::Unicast);

        // Missing cipher rejected on RX
        assert_eq!(
            dispatch_rx_frame::<4, XorTagCipher>(
                &peers,
                None,
                RxPolicy::RegisteredPeersOnly,
                &PEER_A,
                &PEER_B,
                &frame[..tx_len],
                &mut scratch,
                &mut out,
            ),
            Err(EspNowError::CipherRequired)
        );

        let (info, rx_len) = dispatch_rx_frame(
            &peers,
            Some(&mut cipher),
            RxPolicy::RegisteredPeersOnly,
            &PEER_A,
            &PEER_B,
            &frame[..tx_len],
            &mut scratch,
            &mut out,
        )
        .unwrap();
        assert_eq!(info.mode, TxMode::Unicast);
        assert!(info.encrypted);
        assert_eq!(info.version, EspNowVersion::V2);
        assert_eq!(info.random_value, 777);
        assert_eq!(rx_len, payload.len());
        assert_eq!(&out[..rx_len], &payload[..]);
    }

    #[test]
    fn unicast_policy_and_cipher_errors() {
        let mut peers: PeerTable<4> = PeerTable::new();
        peers
            .add(EspNowPeer::new_encrypted(PEER_A, 1, LMK_A))
            .unwrap();

        let mut scratch = [0u8; 64];
        let mut frame = [0u8; 128];
        let mut out = [0u8; 64];

        // Unregistered TX peer rejected
        assert_eq!(
            build_tx_frame::<4, NoCipher>(
                &peers,
                None,
                &PEER_B,
                EspNowVersion::V1,
                1,
                b"x",
                &mut scratch,
                &mut frame,
            ),
            Err(EspNowError::PeerNotFound)
        );

        // Encrypted TX peer without cipher rejected
        assert_eq!(
            build_tx_frame::<4, NoCipher>(
                &peers,
                None,
                &PEER_A,
                EspNowVersion::V1,
                1,
                b"x",
                &mut scratch,
                &mut frame,
            ),
            Err(EspNowError::CipherRequired)
        );

        // Unknown RX unicast obeys RxPolicy
        let (_, tx_len) = build_tx_frame::<4, NoCipher>(
            &peers,
            None,
            &ESPNOW_BROADCAST_MAC,
            EspNowVersion::V1,
            5,
            b"hi",
            &mut scratch,
            &mut frame,
        )
        .unwrap();

        assert_eq!(
            dispatch_rx_frame::<4, NoCipher>(
                &peers,
                None,
                RxPolicy::RegisteredPeersOnly,
                &PEER_B,
                &PEER_A,
                &frame[..tx_len],
                &mut scratch,
                &mut out,
            ),
            Err(EspNowError::PeerNotFound)
        );

        let (info, rx_len) = dispatch_rx_frame::<4, NoCipher>(
            &peers,
            None,
            RxPolicy::AllowUnknownUnicast,
            &PEER_B,
            &PEER_A,
            &frame[..tx_len],
            &mut scratch,
            &mut out,
        )
        .unwrap();
        assert_eq!(info.mode, TxMode::Unicast);
        assert!(!info.encrypted);
        assert_eq!(&out[..rx_len], b"hi");
    }
}
