//! Fixed-capacity ESP-NOW peer table with channel, encryption flag, and LMK metadata.

use crate::frame::ESPNOW_BROADCAST_MAC;
use crate::EspNowError;

/// Length of an ESP-NOW Local Master Key (LMK) in bytes (128-bit).
pub const ESPNOW_KEY_LEN: usize = 16;

/// Validate an ESP-NOW channel number.
///
/// Accepts `0` (use current radio channel), 2.4 GHz channels `1..=14`, and
/// 5 GHz channels `32..=177`.
pub const fn validate_channel(channel: u8) -> Result<(), EspNowError> {
    if channel == 0 || (channel >= 1 && channel <= 14) || (channel >= 32 && channel <= 177) {
        Ok(())
    } else {
        Err(EspNowError::InvalidChannel)
    }
}

/// Metadata for a single registered ESP-NOW peer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EspNowPeer {
    /// Peer 6-byte MAC address.
    pub mac: [u8; 6],
    /// Operating Wi-Fi channel (`0` = current channel).
    pub channel: u8,
    /// Whether unicast frames with this peer are encrypted with `lmk`.
    pub encrypt: bool,
    /// Local Master Key (LMK) used when `encrypt` is `true`.
    pub lmk: [u8; ESPNOW_KEY_LEN],
    /// Local Wi-Fi interface index (for example `0` = STA, `1` = AP).
    pub ifidx: u8,
}

impl EspNowPeer {
    /// Create an unencrypted peer entry.
    pub const fn new_unencrypted(mac: [u8; 6], channel: u8) -> Self {
        Self {
            mac,
            channel,
            encrypt: false,
            lmk: [0u8; ESPNOW_KEY_LEN],
            ifidx: 0,
        }
    }

    /// Create an encrypted peer entry with the given 16-byte LMK.
    pub const fn new_encrypted(mac: [u8; 6], channel: u8, lmk: [u8; ESPNOW_KEY_LEN]) -> Self {
        Self {
            mac,
            channel,
            encrypt: true,
            lmk,
            ifidx: 0,
        }
    }

    /// Set the local Wi-Fi interface index.
    pub const fn with_ifidx(mut self, ifidx: u8) -> Self {
        self.ifidx = ifidx;
        self
    }

    /// Validate peer metadata invariants.
    pub const fn validate(&self) -> Result<(), EspNowError> {
        if let Err(err) = validate_channel(self.channel) {
            return Err(err);
        }
        if self.encrypt && is_broadcast_mac(&self.mac) {
            return Err(EspNowError::BroadcastEncrypted);
        }
        Ok(())
    }
}

const fn is_broadcast_mac(mac: &[u8; 6]) -> bool {
    mac[0] == ESPNOW_BROADCAST_MAC[0]
        && mac[1] == ESPNOW_BROADCAST_MAC[1]
        && mac[2] == ESPNOW_BROADCAST_MAC[2]
        && mac[3] == ESPNOW_BROADCAST_MAC[3]
        && mac[4] == ESPNOW_BROADCAST_MAC[4]
        && mac[5] == ESPNOW_BROADCAST_MAC[5]
}

/// Fixed-capacity `no_std` table of ESP-NOW peers.
#[derive(Clone, Debug)]
pub struct PeerTable<const N: usize> {
    slots: [Option<EspNowPeer>; N],
    len: usize,
}

impl<const N: usize> Default for PeerTable<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> PeerTable<N> {
    /// Create an empty peer table with capacity `N`.
    pub const fn new() -> Self {
        Self {
            slots: [None; N],
            len: 0,
        }
    }

    /// Return the maximum number of peers this table can hold.
    pub const fn capacity(&self) -> usize {
        N
    }

    /// Return the number of registered peers.
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Return `true` if no peers are registered.
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Return `true` if all `N` slots are occupied.
    pub const fn is_full(&self) -> bool {
        self.len >= N
    }

    /// Add a new peer to the table.
    ///
    /// Rejects invalid channels, encrypted broadcast peers, duplicate MACs, and
    /// insertions when the table is full.
    pub fn add(&mut self, peer: EspNowPeer) -> Result<(), EspNowError> {
        peer.validate()?;
        if self.contains(&peer.mac) {
            return Err(EspNowError::DuplicatePeer);
        }
        let slot = self
            .slots
            .iter_mut()
            .find(|s| s.is_none())
            .ok_or(EspNowError::TableFull)?;
        *slot = Some(peer);
        self.len += 1;
        Ok(())
    }

    /// Replace an existing peer's metadata (matched by MAC address).
    pub fn update(&mut self, peer: EspNowPeer) -> Result<(), EspNowError> {
        peer.validate()?;
        let existing = self.get_mut(&peer.mac).ok_or(EspNowError::PeerNotFound)?;
        *existing = peer;
        Ok(())
    }

    /// Remove and return a peer by MAC address.
    pub fn remove(&mut self, mac: &[u8; 6]) -> Result<EspNowPeer, EspNowError> {
        for slot in &mut self.slots {
            if let Some(peer) = slot {
                if &peer.mac == mac {
                    let removed = *peer;
                    *slot = None;
                    self.len = self.len.saturating_sub(1);
                    return Ok(removed);
                }
            }
        }
        Err(EspNowError::PeerNotFound)
    }

    /// Look up a peer by MAC address.
    pub fn get(&self, mac: &[u8; 6]) -> Option<&EspNowPeer> {
        self.slots
            .iter()
            .filter_map(|s| s.as_ref())
            .find(|p| &p.mac == mac)
    }

    /// Look up a mutable reference to a peer by MAC address.
    pub fn get_mut(&mut self, mac: &[u8; 6]) -> Option<&mut EspNowPeer> {
        self.slots
            .iter_mut()
            .filter_map(|s| s.as_mut())
            .find(|p| &p.mac == mac)
    }

    /// Return `true` if a peer with `mac` is registered.
    pub fn contains(&self, mac: &[u8; 6]) -> bool {
        self.get(mac).is_some()
    }

    /// Remove all peers from the table.
    pub fn clear(&mut self) {
        self.slots.fill(None);
        self.len = 0;
    }

    /// Iterate over all registered peers.
    pub fn iter(&self) -> impl Iterator<Item = &EspNowPeer> {
        self.slots.iter().filter_map(|s| s.as_ref())
    }

    /// Count the number of peers configured with encryption enabled.
    pub fn count_encrypted(&self) -> usize {
        self.iter().filter(|p| p.encrypt).count()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAC_A: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
    const MAC_B: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x02];
    const MAC_C: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x03];
    const LMK_1: [u8; ESPNOW_KEY_LEN] = [1; ESPNOW_KEY_LEN];
    const LMK_2: [u8; ESPNOW_KEY_LEN] = [2; ESPNOW_KEY_LEN];

    #[test]
    fn peer_table_crud_and_bounds() {
        let mut table: PeerTable<2> = PeerTable::new();
        assert!(table.is_empty());
        assert_eq!(table.capacity(), 2);

        table.add(EspNowPeer::new_unencrypted(MAC_A, 1)).unwrap();
        assert_eq!(table.len(), 1);
        assert_eq!(table.count_encrypted(), 0);

        // Duplicate rejected
        assert_eq!(
            table.add(EspNowPeer::new_unencrypted(MAC_A, 6)),
            Err(EspNowError::DuplicatePeer)
        );

        table
            .add(EspNowPeer::new_encrypted(MAC_B, 36, LMK_1).with_ifidx(1))
            .unwrap();
        assert!(table.is_full());
        assert_eq!(table.count_encrypted(), 1);

        // Full table rejected
        assert_eq!(
            table.add(EspNowPeer::new_unencrypted(MAC_C, 0)),
            Err(EspNowError::TableFull)
        );

        // Update existing peer
        table
            .update(EspNowPeer::new_encrypted(MAC_A, 11, LMK_2))
            .unwrap();
        assert_eq!(table.count_encrypted(), 2);
        assert_eq!(table.get(&MAC_A).unwrap().channel, 11);
        assert_eq!(table.get(&MAC_A).unwrap().lmk, LMK_2);

        // Update missing peer rejected
        assert_eq!(
            table.update(EspNowPeer::new_unencrypted(MAC_C, 1)),
            Err(EspNowError::PeerNotFound)
        );

        // Remove peer and reuse slot
        let removed = table.remove(&MAC_B).unwrap();
        assert_eq!(removed.mac, MAC_B);
        assert_eq!(removed.ifidx, 1);
        assert_eq!(table.len(), 1);
        assert_eq!(table.remove(&MAC_B), Err(EspNowError::PeerNotFound));

        table.add(EspNowPeer::new_unencrypted(MAC_C, 0)).unwrap();
        assert_eq!(table.len(), 2);

        table.clear();
        assert!(table.is_empty());
    }

    #[test]
    fn peer_validation_rules() {
        let mut table: PeerTable<4> = PeerTable::new();
        assert_eq!(
            table.add(EspNowPeer::new_encrypted(ESPNOW_BROADCAST_MAC, 1, LMK_1)),
            Err(EspNowError::BroadcastEncrypted)
        );
        assert!(table
            .add(EspNowPeer::new_unencrypted(ESPNOW_BROADCAST_MAC, 1))
            .is_ok());

        for bad_ch in [15u8, 31, 178, 255] {
            assert_eq!(validate_channel(bad_ch), Err(EspNowError::InvalidChannel));
        }
        for good_ch in [0u8, 1, 6, 14, 32, 36, 149, 177] {
            assert!(validate_channel(good_ch).is_ok());
        }
    }
}
