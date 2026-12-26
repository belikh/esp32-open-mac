//! AWDL vendor-specific IEEE 802.11 action frame header and TLV framing codec.
//!
//! All parsing functions operate purely on borrowed slices without allocation
//! and never panic on malformed, truncated, or adversarial input.

use crate::{AwdlError, AwdlVersion, FrameSubtype};

/// IEEE 802.11 Vendor-Specific Action Frame category byte.
pub const AWDL_ACTION_CATEGORY: u8 = 0x7F;
/// Apple Inc. OUI (`00:17:F2`).
pub const AWDL_OUI: [u8; 3] = [0x00, 0x17, 0xF2];
/// AWDL OUI type byte.
pub const AWDL_OUI_TYPE: u8 = 0x08;
/// Fixed length of the AWDL action frame header (category through `target_tx_time`).
pub const AWDL_FRAME_HEADER_LEN: usize = 12;
/// Fixed length of a TLV header (`type: u8`, `length: u16` LE).
pub const AWDL_TLV_HEADER_LEN: usize = 3;

/// Decoded fixed header of an AWDL action frame body.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AwdlFrameHeader {
    /// Protocol version byte (`(major << 4) | minor`).
    pub version: AwdlVersion,
    /// Frame subtype (PSF or MIF).
    pub subtype: FrameSubtype,
    /// Reserved byte (usually `0x00`).
    pub reserved: u8,
    /// PHY transmit timestamp in microseconds modulo 65536 (little-endian on wire).
    pub phy_tx_time: u16,
    /// Target transmit timestamp in microseconds modulo 65536 (little-endian on wire).
    pub target_tx_time: u16,
}

impl AwdlFrameHeader {
    /// Create a new AWDL v1.0 header with zeroed reserved byte.
    #[inline]
    pub const fn new(subtype: FrameSubtype, phy_tx_time: u16, target_tx_time: u16) -> Self {
        Self {
            version: AwdlVersion::V1_0,
            subtype,
            reserved: 0,
            phy_tx_time,
            target_tx_time,
        }
    }

    /// Encode this header into the first 12 bytes of `out`.
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, AwdlError> {
        let dst = out
            .get_mut(..AWDL_FRAME_HEADER_LEN)
            .ok_or(AwdlError::BufferTooSmall)?;
        let phy = self.phy_tx_time.to_le_bytes();
        let target = self.target_tx_time.to_le_bytes();
        dst[0] = AWDL_ACTION_CATEGORY;
        dst[1] = AWDL_OUI[0];
        dst[2] = AWDL_OUI[1];
        dst[3] = AWDL_OUI[2];
        dst[4] = AWDL_OUI_TYPE;
        dst[5] = self.version.0;
        dst[6] = self.subtype as u8;
        dst[7] = self.reserved;
        dst[8] = phy[0];
        dst[9] = phy[1];
        dst[10] = target[0];
        dst[11] = target[1];
        Ok(AWDL_FRAME_HEADER_LEN)
    }

    /// Parse an AWDL fixed header from the start of `input`.
    pub fn parse(input: &[u8]) -> Result<(Self, &[u8]), AwdlError> {
        let hdr = input
            .get(..AWDL_FRAME_HEADER_LEN)
            .ok_or(AwdlError::Truncated)?;
        let category = hdr[0];
        if category != AWDL_ACTION_CATEGORY {
            return Err(AwdlError::InvalidCategory(category));
        }
        let oui = [hdr[1], hdr[2], hdr[3]];
        if oui != AWDL_OUI {
            return Err(AwdlError::InvalidOui(oui));
        }
        let oui_type = hdr[4];
        if oui_type != AWDL_OUI_TYPE {
            return Err(AwdlError::InvalidOuiType(oui_type));
        }
        let subtype = FrameSubtype::from_byte(hdr[6]).ok_or(AwdlError::InvalidSubtype(hdr[6]))?;
        let phy_tx_time = u16::from_le_bytes([hdr[8], hdr[9]]);
        let target_tx_time = u16::from_le_bytes([hdr[10], hdr[11]]);
        let payload = input
            .get(AWDL_FRAME_HEADER_LEN..)
            .ok_or(AwdlError::Truncated)?;
        Ok((
            Self {
                version: AwdlVersion(hdr[5]),
                subtype,
                reserved: hdr[7],
                phy_tx_time,
                target_tx_time,
            },
            payload,
        ))
    }
}

/// Borrowed view of a parsed AWDL action frame body.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AwdlFrameRef<'a> {
    /// Decoded fixed header.
    pub header: AwdlFrameHeader,
    /// Raw trailing TLV byte stream.
    pub tlv_bytes: &'a [u8],
}

impl<'a> AwdlFrameRef<'a> {
    /// Iterate over raw TLVs in this frame.
    #[inline]
    pub fn tlvs(&self) -> TlvIter<'a> {
        TlvIter::new(self.tlv_bytes)
    }
}

/// Parse an AWDL action frame body (starting at the 802.11 category byte).
#[inline]
pub fn parse_action_frame(input: &[u8]) -> Result<AwdlFrameRef<'_>, AwdlError> {
    let (header, tlv_bytes) = AwdlFrameHeader::parse(input)?;
    Ok(AwdlFrameRef { header, tlv_bytes })
}

/// Encode an AWDL action frame header followed by caller-provided TLV payload bytes.
pub fn encode_action_frame(
    header: &AwdlFrameHeader,
    tlv_bytes: &[u8],
    out: &mut [u8],
) -> Result<usize, AwdlError> {
    let total = AWDL_FRAME_HEADER_LEN
        .checked_add(tlv_bytes.len())
        .ok_or(AwdlError::Overflow)?;
    if out.len() < total {
        return Err(AwdlError::BufferTooSmall);
    }
    header.encode(out)?;
    if let Some(dst) = out.get_mut(AWDL_FRAME_HEADER_LEN..total) {
        dst.copy_from_slice(tlv_bytes);
        Ok(total)
    } else {
        Err(AwdlError::BufferTooSmall)
    }
}

/// Borrowed view of a single raw TLV element.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TlvRef<'a> {
    /// Raw TLV type byte.
    pub tlv_type: u8,
    /// TLV value slice.
    pub value: &'a [u8],
}

/// Zero-copy, bounds-checked iterator over raw TLVs.
///
/// If a trailing fragment is truncated or declares a length past the end of
/// the buffer, the iterator yields `Some(Err(AwdlError::Truncated))` and stops.
#[derive(Clone, Copy, Debug)]
pub struct TlvIter<'a> {
    remaining: &'a [u8],
}

impl<'a> TlvIter<'a> {
    /// Create a new iterator over raw TLV bytes.
    #[inline]
    pub const fn new(bytes: &'a [u8]) -> Self {
        Self { remaining: bytes }
    }
}

impl<'a> Iterator for TlvIter<'a> {
    type Item = Result<TlvRef<'a>, AwdlError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining.is_empty() {
            return None;
        }
        let header = match self.remaining.get(..AWDL_TLV_HEADER_LEN) {
            Some(h) => h,
            None => {
                self.remaining = &[];
                return Some(Err(AwdlError::Truncated));
            }
        };
        let tlv_type = header[0];
        let len = u16::from_le_bytes([header[1], header[2]]) as usize;
        let end = match AWDL_TLV_HEADER_LEN.checked_add(len) {
            Some(e) => e,
            None => {
                self.remaining = &[];
                return Some(Err(AwdlError::Truncated));
            }
        };
        let value = match self.remaining.get(AWDL_TLV_HEADER_LEN..end) {
            Some(v) => v,
            None => {
                self.remaining = &[];
                return Some(Err(AwdlError::Truncated));
            }
        };
        self.remaining = self.remaining.get(end..).unwrap_or(&[]);
        Some(Ok(TlvRef { tlv_type, value }))
    }
}

/// Helper for sequentially encoding TLVs into a caller-owned byte buffer.
pub struct TlvEncoder<'a> {
    buf: &'a mut [u8],
    pos: usize,
}

impl<'a> TlvEncoder<'a> {
    /// Create a new encoder writing into `buf`.
    #[inline]
    pub fn new(buf: &'a mut [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    /// Number of bytes written so far.
    #[inline]
    pub const fn len(&self) -> usize {
        self.pos
    }

    /// Whether zero bytes have been written.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.pos == 0
    }

    /// Reserve and write a raw TLV `(tlv_type, value)`.
    pub fn write_raw(&mut self, tlv_type: u8, value: &[u8]) -> Result<(), AwdlError> {
        let len_u16 = u16::try_from(value.len()).map_err(|_| AwdlError::InvalidTlvLength {
            tlv_type,
            length: value.len(),
        })?;
        let needed = AWDL_TLV_HEADER_LEN
            .checked_add(value.len())
            .ok_or(AwdlError::Overflow)?;
        let end = self.pos.checked_add(needed).ok_or(AwdlError::Overflow)?;
        let dst = self
            .buf
            .get_mut(self.pos..end)
            .ok_or(AwdlError::BufferTooSmall)?;
        let len_bytes = len_u16.to_le_bytes();
        dst[0] = tlv_type;
        dst[1] = len_bytes[0];
        dst[2] = len_bytes[1];
        if let Some(val_dst) = dst.get_mut(AWDL_TLV_HEADER_LEN..) {
            val_dst.copy_from_slice(value);
        } else {
            return Err(AwdlError::BufferTooSmall);
        }
        self.pos = end;
        Ok(())
    }

    /// Finish encoding and return the written slice.
    #[inline]
    pub fn finish(&self) -> &[u8] {
        self.buf.get(..self.pos).unwrap_or(&[])
    }
}
