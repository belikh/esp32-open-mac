//! Nintendo vendor-specific beacon IE (`0xDD`, OUI `00:09:BF`) codec.

use crate::DsWifiError;

/// IEEE 802.11 Vendor-Specific Information Element tag ID.
pub const WIFI_IE_VENDOR_SPECIFIC: u8 = 0xDD;

/// Nintendo Co., Ltd. OUI used in DS local wireless beacon IEs.
pub const NINTENDO_OUI: [u8; 3] = [0x00, 0x09, 0xBF];

/// Vendor IE payload type for DS Multi-Play / NiFi / PictoChat beacons.
pub const NINTENDO_IE_TYPE_MP: u8 = 0x00;

/// Maximum number of player slots tracked by a DS beacon bitmask (AID 0..=15).
pub const MAX_PLAYERS: u8 = 16;

/// Maximum host display name length stored in an optional extended IE field (bytes).
pub const MAX_HOST_NAME_LEN: usize = 20;

/// Minimum IE payload length (excluding the 2-byte tag + length header):
/// OUI(3) + type(1) + game_id(4) + stream_code(2) + cmd_size(2) + reply_size(2)
/// + flags(1) + max_players(1) + player_mask(2) = 18 bytes.
pub const NINTENDO_IE_MIN_PAYLOAD_LEN: usize = 18;

/// Four-byte Nintendo DS game or application identifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct GameId(pub [u8; 4]);

impl GameId {
    /// Construct a [`GameId`] from four raw bytes.
    pub const fn new(bytes: [u8; 4]) -> Self {
        Self(bytes)
    }

    /// Return the underlying four-byte identifier.
    pub const fn as_bytes(&self) -> &[u8; 4] {
        &self.0
    }

    /// Identifier commonly used for PictoChat / generic NiFi rooms.
    pub const PICTOCHAT: Self = Self(*b"PICT");
}

/// Bitmask tracking occupied DS player slots (bit `n` corresponds to slot/AID `n`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PlayerSlots(pub u16);

impl PlayerSlots {
    /// Empty slot bitmask with no players present.
    pub const EMPTY: Self = Self(0);

    /// Return `true` if the given slot index (0..=15) is marked occupied.
    pub const fn is_occupied(self, slot: u8) -> bool {
        if slot >= MAX_PLAYERS {
            return false;
        }
        (self.0 & (1u16 << slot)) != 0
    }

    /// Mark a slot index (0..=15) as occupied.
    pub fn set(&mut self, slot: u8) -> Result<(), DsWifiError> {
        if slot >= MAX_PLAYERS {
            return Err(DsWifiError::InvalidFieldValue);
        }
        self.0 |= 1u16 << slot;
        Ok(())
    }

    /// Clear a slot index (0..=15).
    pub fn clear(&mut self, slot: u8) -> Result<(), DsWifiError> {
        if slot >= MAX_PLAYERS {
            return Err(DsWifiError::InvalidFieldValue);
        }
        self.0 &= !(1u16 << slot);
        Ok(())
    }

    /// Return the number of occupied slots.
    pub const fn count(self) -> u8 {
        self.0.count_ones() as u8
    }

    /// Return the raw 16-bit bitmask.
    pub const fn bits(self) -> u16 {
        self.0
    }

    /// Find the lowest free client slot in `1..=15` bounded by `max_players`.
    pub fn first_free_client_slot(self, max_players: u8) -> Option<u8> {
        let limit = max_players.min(MAX_PLAYERS);
        let mut slot = 1u8;
        while slot < limit {
            if !self.is_occupied(slot) {
                return Some(slot);
            }
            slot += 1;
        }
        None
    }
}

/// Bitflags carried in the DS beacon vendor IE.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BeaconFlags(pub u8);

impl BeaconFlags {
    /// New clients are permitted to join this room.
    pub const ENTRY_PERMITTED: u8 = 1 << 0;
    /// Multi-boot / Download Play image is available.
    pub const MULTI_BOOT: u8 = 1 << 1;
    /// Room is a PictoChat session rather than a game cartridge room.
    pub const PICTOCHAT: u8 = 1 << 2;
    /// Host is currently in active gameplay rather than lobby wait.
    pub const IN_GAME: u8 = 1 << 3;

    /// Return whether new clients may join.
    pub const fn entry_permitted(self) -> bool {
        (self.0 & Self::ENTRY_PERMITTED) != 0
    }

    /// Return whether the room advertises multi-boot / Download Play.
    pub const fn multi_boot(self) -> bool {
        (self.0 & Self::MULTI_BOOT) != 0
    }

    /// Return whether this is a PictoChat room.
    pub const fn is_pictochat(self) -> bool {
        (self.0 & Self::PICTOCHAT) != 0
    }

    /// Return whether the host reports active gameplay.
    pub const fn in_game(self) -> bool {
        (self.0 & Self::IN_GAME) != 0
    }
}

/// Parsed Nintendo DS Multi-Play / NiFi / PictoChat vendor-specific beacon IE.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NintendoBeaconIe<'a> {
    /// Four-byte game or application identifier.
    pub game_id: GameId,
    /// Two-byte stream/session discriminator.
    pub stream_code: u16,
    /// Host-to-client command payload size in bytes.
    pub cmd_data_size: u16,
    /// Client-to-host reply payload size in bytes.
    pub reply_data_size: u16,
    /// Room flags.
    pub flags: BeaconFlags,
    /// Maximum number of players allowed (1..=16).
    pub max_players: u8,
    /// Occupied player slot bitmask.
    pub player_slots: PlayerSlots,
    /// Optional raw host name bytes (up to [`MAX_HOST_NAME_LEN`]).
    pub host_name: &'a [u8],
}

impl<'a> NintendoBeaconIe<'a> {
    /// Return the encoded IE length including the 2-byte tag and length header.
    pub const fn encoded_len(&self) -> usize {
        2 + NINTENDO_IE_MIN_PAYLOAD_LEN + self.host_name.len()
    }
}

/// Parse a single Nintendo vendor-specific beacon IE starting at tag `0xDD`.
///
/// Never panics on truncated or malformed input.
pub fn parse_nintendo_ie(buf: &[u8]) -> Result<NintendoBeaconIe<'_>, DsWifiError> {
    if buf.len() < 2 {
        return Err(DsWifiError::Truncated);
    }
    let tag = *buf.first().ok_or(DsWifiError::Truncated)?;
    let ie_len = *buf.get(1).ok_or(DsWifiError::Truncated)? as usize;
    if tag != WIFI_IE_VENDOR_SPECIFIC {
        return Err(DsWifiError::NotDsFrame);
    }
    let end = 2usize.checked_add(ie_len).ok_or(DsWifiError::InvalidIeLength)?;
    let payload = buf.get(2..end).ok_or(DsWifiError::Truncated)?;
    if payload.len() < NINTENDO_IE_MIN_PAYLOAD_LEN {
        return Err(DsWifiError::InvalidIeLength);
    }
    if payload.get(0..3) != Some(&NINTENDO_OUI[..]) {
        return Err(DsWifiError::NotDsFrame);
    }
    let ie_type = *payload.get(3).ok_or(DsWifiError::Truncated)?;
    if ie_type != NINTENDO_IE_TYPE_MP {
        return Err(DsWifiError::NotDsFrame);
    }

    let game_slice = payload.get(4..8).ok_or(DsWifiError::Truncated)?;
    let game_id = GameId([
        *game_slice.first().ok_or(DsWifiError::Truncated)?,
        *game_slice.get(1).ok_or(DsWifiError::Truncated)?,
        *game_slice.get(2).ok_or(DsWifiError::Truncated)?,
        *game_slice.get(3).ok_or(DsWifiError::Truncated)?,
    ]);
    let stream_code = read_u16_le(payload, 8)?;
    let cmd_data_size = read_u16_le(payload, 10)?;
    let reply_data_size = read_u16_le(payload, 12)?;
    let flags = BeaconFlags(*payload.get(14).ok_or(DsWifiError::Truncated)?);
    let max_players = *payload.get(15).ok_or(DsWifiError::Truncated)?;
    if max_players == 0 || max_players > MAX_PLAYERS {
        return Err(DsWifiError::InvalidFieldValue);
    }
    let player_slots = PlayerSlots(read_u16_le(payload, 16)?);
    let host_name = payload.get(18..).ok_or(DsWifiError::Truncated)?;
    if host_name.len() > MAX_HOST_NAME_LEN {
        return Err(DsWifiError::InvalidFieldValue);
    }

    Ok(NintendoBeaconIe {
        game_id,
        stream_code,
        cmd_data_size,
        reply_data_size,
        flags,
        max_players,
        player_slots,
        host_name,
    })
}

/// Encode a [`NintendoBeaconIe`] into `out`, returning the number of bytes written.
pub fn encode_nintendo_ie(
    ie: &NintendoBeaconIe<'_>,
    out: &mut [u8],
) -> Result<usize, DsWifiError> {
    if ie.max_players == 0 || ie.max_players > MAX_PLAYERS {
        return Err(DsWifiError::InvalidFieldValue);
    }
    if ie.host_name.len() > MAX_HOST_NAME_LEN {
        return Err(DsWifiError::InvalidFieldValue);
    }
    let payload_len = NINTENDO_IE_MIN_PAYLOAD_LEN + ie.host_name.len();
    if payload_len > u8::MAX as usize {
        return Err(DsWifiError::InvalidIeLength);
    }
    let total = 2 + payload_len;
    let dst = out.get_mut(..total).ok_or(DsWifiError::BufferTooSmall)?;

    dst[0] = WIFI_IE_VENDOR_SPECIFIC;
    dst[1] = payload_len as u8;
    dst[2..5].copy_from_slice(&NINTENDO_OUI);
    dst[5] = NINTENDO_IE_TYPE_MP;
    dst[6..10].copy_from_slice(&ie.game_id.0);
    dst[10..12].copy_from_slice(&ie.stream_code.to_le_bytes());
    dst[12..14].copy_from_slice(&ie.cmd_data_size.to_le_bytes());
    dst[14..16].copy_from_slice(&ie.reply_data_size.to_le_bytes());
    dst[16] = ie.flags.0;
    dst[17] = ie.max_players;
    dst[18..20].copy_from_slice(&ie.player_slots.0.to_le_bytes());
    if !ie.host_name.is_empty() {
        dst[20..total].copy_from_slice(ie.host_name);
    }
    Ok(total)
}

/// Scan a sequence of 802.11 tagged parameters and parse the first Nintendo DS IE.
///
/// Rejects truncated IE chains cleanly without panicking.
pub fn find_nintendo_ie(tagged_params: &[u8]) -> Result<NintendoBeaconIe<'_>, DsWifiError> {
    let mut offset = 0usize;
    while offset < tagged_params.len() {
        let tag = *tagged_params.get(offset).ok_or(DsWifiError::Truncated)?;
        let len = *tagged_params.get(offset + 1).ok_or(DsWifiError::Truncated)? as usize;
        let next = offset
            .checked_add(2)
            .and_then(|v| v.checked_add(len))
            .ok_or(DsWifiError::InvalidIeLength)?;
        let element = tagged_params
            .get(offset..next)
            .ok_or(DsWifiError::Truncated)?;
        if tag == WIFI_IE_VENDOR_SPECIFIC {
            if let Ok(parsed) = parse_nintendo_ie(element) {
                return Ok(parsed);
            }
        }
        offset = next;
    }
    Err(DsWifiError::NotDsFrame)
}

fn read_u16_le(buf: &[u8], offset: usize) -> Result<u16, DsWifiError> {
    let b0 = *buf.get(offset).ok_or(DsWifiError::Truncated)?;
    let b1 = *buf.get(offset + 1).ok_or(DsWifiError::Truncated)?;
    Ok(u16::from_le_bytes([b0, b1]))
}
