//! Sony PSP Ad-Hoc SSID, product/game code, and room name codecs.

use crate::PspError;

/// Maximum IEEE 802.11 SSID length in bytes.
pub const MAX_SSID_LEN: usize = 32;

/// Length of a PSP product/game code (for example `ULUS10041`).
pub const PRODUCT_CODE_LEN: usize = 9;

/// Length of the PSP Ad-Hoc SSID prefix (`PSP_A` or `PSP_S`).
pub const PSP_PREFIX_LEN: usize = 5;

/// Maximum room/group name length inside a 32-byte PSP SSID (`32 - 5 - 9 = 18`).
pub const MAX_ROOM_NAME_LEN: usize = MAX_SSID_LEN - PSP_PREFIX_LEN - PRODUCT_CODE_LEN;

/// PSP Ad-Hoc SSID mode prefix.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PspMode {
    /// Standard game Ad-Hoc room (`PSP_A`).
    AdHoc,
    /// System/utility Ad-Hoc room (`PSP_S`).
    System,
}

impl PspMode {
    /// Return the 5-byte SSID prefix for this mode.
    pub const fn prefix(self) -> &'static [u8; PSP_PREFIX_LEN] {
        match self {
            Self::AdHoc => b"PSP_A",
            Self::System => b"PSP_S",
        }
    }
}

/// Validated 9-byte ASCII alphanumeric PSP product/game code.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ProductCode([u8; PRODUCT_CODE_LEN]);

impl ProductCode {
    /// Parse and validate a 9-byte product/game code.
    pub fn parse(bytes: &[u8]) -> Result<Self, PspError> {
        if bytes.len() != PRODUCT_CODE_LEN {
            return Err(PspError::InvalidProductCode);
        }
        let mut out = [0u8; PRODUCT_CODE_LEN];
        for (idx, &b) in bytes.iter().enumerate() {
            if !b.is_ascii_alphanumeric() {
                return Err(PspError::InvalidProductCode);
            }
            out[idx] = b;
        }
        Ok(Self(out))
    }

    /// Return the underlying 9-byte array.
    pub const fn as_bytes(&self) -> &[u8; PRODUCT_CODE_LEN] {
        &self.0
    }
}

/// Fixed-capacity room/group name (up to [`MAX_ROOM_NAME_LEN`] printable ASCII bytes).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct RoomName {
    bytes: [u8; MAX_ROOM_NAME_LEN],
    len: u8,
}

impl RoomName {
    /// Empty room name.
    pub const EMPTY: Self = Self {
        bytes: [0u8; MAX_ROOM_NAME_LEN],
        len: 0,
    };

    /// Parse and validate a room name slice.
    pub fn parse(raw: &[u8]) -> Result<Self, PspError> {
        if raw.len() > MAX_ROOM_NAME_LEN {
            return Err(PspError::InvalidRoomName);
        }
        let mut bytes = [0u8; MAX_ROOM_NAME_LEN];
        for (idx, &b) in raw.iter().enumerate() {
            if !(0x20..=0x7E).contains(&b) {
                return Err(PspError::InvalidRoomName);
            }
            bytes[idx] = b;
        }
        Ok(Self {
            bytes,
            len: raw.len() as u8,
        })
    }

    /// Return the active room name bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len as usize]
    }

    /// Return the length in bytes.
    pub const fn len(&self) -> usize {
        self.len as usize
    }

    /// Return `true` when the room name is empty.
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }
}

/// Parsed Sony PSP Ad-Hoc SSID (`PSP_A<ProductCode><RoomName>` or `PSP_S...`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PspSsid {
    /// Mode prefix (`PSP_A` or `PSP_S`).
    pub mode: PspMode,
    /// Nine-byte game/product code.
    pub product_code: ProductCode,
    /// Optional room/group name (0..=18 bytes).
    pub room_name: RoomName,
}

impl PspSsid {
    /// Parse a raw 802.11 SSID byte slice into a [`PspSsid`].
    pub fn parse(ssid: &[u8]) -> Result<Self, PspError> {
        if ssid.len() > MAX_SSID_LEN {
            return Err(PspError::InvalidRoomName);
        }
        if ssid.len() < PSP_PREFIX_LEN + PRODUCT_CODE_LEN {
            return Err(PspError::NotPspFrame);
        }
        let prefix = ssid.get(0..PSP_PREFIX_LEN).ok_or(PspError::Truncated)?;
        let mode = match prefix {
            b"PSP_A" => PspMode::AdHoc,
            b"PSP_S" => PspMode::System,
            _ => return Err(PspError::NotPspFrame),
        };
        let code_slice = ssid
            .get(PSP_PREFIX_LEN..PSP_PREFIX_LEN + PRODUCT_CODE_LEN)
            .ok_or(PspError::Truncated)?;
        let product_code = ProductCode::parse(code_slice)?;
        let room_slice = ssid
            .get(PSP_PREFIX_LEN + PRODUCT_CODE_LEN..)
            .ok_or(PspError::Truncated)?;
        let room_name = RoomName::parse(room_slice)?;
        Ok(Self {
            mode,
            product_code,
            room_name,
        })
    }

    /// Encode this [`PspSsid`] into `out`, returning the number of bytes written.
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, PspError> {
        let total = PSP_PREFIX_LEN + PRODUCT_CODE_LEN + self.room_name.len();
        let dst = out.get_mut(..total).ok_or(PspError::BufferTooSmall)?;
        dst[0..PSP_PREFIX_LEN].copy_from_slice(self.mode.prefix());
        dst[PSP_PREFIX_LEN..PSP_PREFIX_LEN + PRODUCT_CODE_LEN]
            .copy_from_slice(self.product_code.as_bytes());
        if !self.room_name.is_empty() {
            dst[PSP_PREFIX_LEN + PRODUCT_CODE_LEN..total]
                .copy_from_slice(self.room_name.as_bytes());
        }
        Ok(total)
    }
}
