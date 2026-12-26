//! ESP-NOW Vendor-Specific Action frame header and element codec.
//!
//! Wire layout (802.11 Action frame body):
//!
//! ```text
//! +----------+-----------+------------+-----------------------------------+
//! | Category |    OUI    |   Random   | Vendor-Specific Element(s) (0xDD) |
//! |  (0x7F)  | 18:FE:34  |  (4 bytes) |       1 (v1) or 1..=6 (v2)        |
//! +----------+-----------+------------+-----------------------------------+
//!     1 B        3 B         4 B
//!
//! Each Vendor-Specific Element:
//! +----------+--------+----------+------+---------+-----------------------+
//! | Elem ID  | Length |   OUI    | Type | Version |         Body          |
//! |  (0xDD)  | 5 + N  | 18:FE:34 | 0x04 |  1 / 2  |    0..=250 bytes      |
//! +----------+--------+----------+------+---------+-----------------------+
//!     1 B       1 B       3 B      1 B      1 B             N B
//! ```

use crate::EspNowError;

/// IEEE 802.11 Action frame category code for Vendor-Specific frames.
pub const ESPNOW_CATEGORY_VENDOR_SPECIFIC: u8 = 0x7F;
/// Espressif organisationally unique identifier (OUI).
pub const ESPNOW_OUI: [u8; 3] = [0x18, 0xFE, 0x34];
/// IEEE 802.11 Information Element ID for Vendor-Specific elements.
pub const ESPNOW_ELEMENT_ID_VENDOR: u8 = 0xDD;
/// ESP-NOW element type byte inside the vendor-specific element.
pub const ESPNOW_TYPE: u8 = 0x04;
/// ESP-NOW protocol version 1 (max 250-byte payload).
pub const ESPNOW_VERSION_V1: u8 = 1;
/// ESP-NOW protocol version 2 (max 1470-byte payload).
pub const ESPNOW_VERSION_V2: u8 = 2;

/// Maximum payload length for ESP-NOW v1 frames (bytes).
pub const ESPNOW_V1_MAX_DATA_LEN: usize = 250;
/// Maximum payload length for ESP-NOW v2 frames (bytes).
pub const ESPNOW_V2_MAX_DATA_LEN: usize = 1470;
/// Maximum payload chunk carried inside a single `0xDD` element (`255 - 5`).
pub const ESPNOW_MAX_IE_PAYLOAD_LEN: usize = 250;

/// Length of the Vendor-Specific Action header (`category + OUI + random`).
pub const ESPNOW_ACTION_HEADER_LEN: usize = 8;
/// Number of fixed bytes counted inside an element's `length` field (`OUI + type + version`).
pub const ESPNOW_IE_FIXED_LEN: usize = 5;
/// Total header length of a single vendor-specific element (`id + length + OUI + type + version`).
pub const ESPNOW_IE_HEADER_LEN: usize = 2 + ESPNOW_IE_FIXED_LEN;
/// Minimum valid ESP-NOW Action frame body length (header + one empty element).
pub const ESPNOW_MIN_FRAME_LEN: usize = ESPNOW_ACTION_HEADER_LEN + ESPNOW_IE_HEADER_LEN;
/// Maximum valid ESP-NOW v1 Action frame body length.
pub const ESPNOW_MAX_V1_FRAME_LEN: usize =
    ESPNOW_ACTION_HEADER_LEN + ESPNOW_IE_HEADER_LEN + ESPNOW_V1_MAX_DATA_LEN;
/// Maximum number of `0xDD` elements required for a 1470-byte v2 payload.
pub const ESPNOW_MAX_V2_IES: usize = 6;
/// Maximum valid ESP-NOW v2 Action frame body length.
pub const ESPNOW_MAX_V2_FRAME_LEN: usize =
    ESPNOW_ACTION_HEADER_LEN + (ESPNOW_MAX_V2_IES * ESPNOW_IE_HEADER_LEN) + ESPNOW_V2_MAX_DATA_LEN;

/// IEEE 802.11 broadcast MAC address.
pub const ESPNOW_BROADCAST_MAC: [u8; 6] = [0xFF; 6];

/// ESP-NOW protocol version.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum EspNowVersion {
    /// Version 1: single element, payload up to 250 bytes.
    V1 = ESPNOW_VERSION_V1,
    /// Version 2: up to 6 elements, payload up to 1470 bytes.
    V2 = ESPNOW_VERSION_V2,
}

impl EspNowVersion {
    /// Parse a version byte from the wire.
    pub const fn from_u8(val: u8) -> Result<Self, EspNowError> {
        match val {
            ESPNOW_VERSION_V1 => Ok(Self::V1),
            ESPNOW_VERSION_V2 => Ok(Self::V2),
            _ => Err(EspNowError::UnsupportedVersion),
        }
    }

    /// Return the wire version byte.
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Return the maximum payload length permitted by this version.
    pub const fn max_payload_len(self) -> usize {
        match self {
            Self::V1 => ESPNOW_V1_MAX_DATA_LEN,
            Self::V2 => ESPNOW_V2_MAX_DATA_LEN,
        }
    }
}

/// Decoded 8-byte Vendor-Specific Action frame header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EspNowActionHeader {
    /// Action frame category (always [`ESPNOW_CATEGORY_VENDOR_SPECIFIC`]).
    pub category: u8,
    /// OUI (always [`ESPNOW_OUI`]).
    pub oui: [u8; 3],
    /// 4-byte random value (little-endian on the wire).
    pub random_value: u32,
}

impl EspNowActionHeader {
    /// Construct a standard ESP-NOW header with the given random value.
    pub const fn new(random_value: u32) -> Self {
        Self {
            category: ESPNOW_CATEGORY_VENDOR_SPECIFIC,
            oui: ESPNOW_OUI,
            random_value,
        }
    }

    /// Encode the 8-byte header into `out`.
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, EspNowError> {
        let dst = out
            .get_mut(..ESPNOW_ACTION_HEADER_LEN)
            .ok_or(EspNowError::BufferTooSmall)?;
        dst[0] = self.category;
        dst[1..4].copy_from_slice(&self.oui);
        dst[4..8].copy_from_slice(&self.random_value.to_le_bytes());
        Ok(ESPNOW_ACTION_HEADER_LEN)
    }

    /// Parse and validate an 8-byte ESP-NOW Action header from the start of `buf`.
    pub fn parse(buf: &[u8]) -> Result<Self, EspNowError> {
        let hdr = buf
            .get(..ESPNOW_ACTION_HEADER_LEN)
            .ok_or(EspNowError::Truncated)?;
        let category = hdr[0];
        let oui = [hdr[1], hdr[2], hdr[3]];
        if category != ESPNOW_CATEGORY_VENDOR_SPECIFIC || oui != ESPNOW_OUI {
            return Err(EspNowError::NotEspNowFrame);
        }
        let random_value = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);
        Ok(Self {
            category,
            oui,
            random_value,
        })
    }
}

/// Zero-copy view of a single ESP-NOW Vendor-Specific element (`0xDD`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EspNowElement<'a> {
    /// Protocol version carried by this element.
    pub version: EspNowVersion,
    /// Borrowed payload chunk (0..=250 bytes).
    pub payload: &'a [u8],
}

/// Zero-copy iterator over consecutive ESP-NOW Vendor-Specific elements.
#[derive(Clone, Copy, Debug)]
pub struct EspNowElementIter<'a> {
    remaining: &'a [u8],
}

impl<'a> EspNowElementIter<'a> {
    /// Create an iterator starting at the first element byte after the Action header.
    pub const fn new(elements_buf: &'a [u8]) -> Self {
        Self {
            remaining: elements_buf,
        }
    }

    /// Return the unparsed trailing bytes.
    pub const fn remaining(&self) -> &'a [u8] {
        self.remaining
    }
}

impl<'a> Iterator for EspNowElementIter<'a> {
    type Item = Result<EspNowElement<'a>, EspNowError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining.is_empty() {
            return None;
        }
        match parse_single_element(self.remaining) {
            Ok((elem, consumed)) => {
                // Safe because parse_single_element guarantees consumed <= self.remaining.len().
                self.remaining = self.remaining.get(consumed..).unwrap_or(&[]);
                Some(Ok(elem))
            }
            Err(err) => {
                // Terminate iteration on error so callers never loop infinitely.
                self.remaining = &[];
                Some(Err(err))
            }
        }
    }
}

/// Zero-copy representation of a single-element ESP-NOW Action frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EspNowFrame<'a> {
    /// Decoded 8-byte Vendor-Specific Action header.
    pub header: EspNowActionHeader,
    /// Protocol version.
    pub version: EspNowVersion,
    /// Borrowed payload slice (0..=250 bytes).
    pub payload: &'a [u8],
}

/// Calculate the exact encoded byte length for a frame with the given version
/// and payload length.
pub fn encoded_len(version: EspNowVersion, payload_len: usize) -> Result<usize, EspNowError> {
    if payload_len > version.max_payload_len() {
        return Err(EspNowError::PayloadTooLarge);
    }
    let ie_count = if payload_len == 0 {
        1
    } else {
        payload_len.div_ceil(ESPNOW_MAX_IE_PAYLOAD_LEN)
    };
    let ie_overhead = ie_count
        .checked_mul(ESPNOW_IE_HEADER_LEN)
        .ok_or(EspNowError::PayloadTooLarge)?;
    ESPNOW_ACTION_HEADER_LEN
        .checked_add(ie_overhead)
        .and_then(|n| n.checked_add(payload_len))
        .ok_or(EspNowError::PayloadTooLarge)
}

/// Encode an ESP-NOW Vendor-Specific Action frame body into `out`.
///
/// For v1, payloads up to 250 bytes are encoded in a single `0xDD` element.
/// For v2, payloads up to 1470 bytes are split across consecutive `0xDD`
/// elements of up to 250 bytes each.
pub fn encode_frame(
    version: EspNowVersion,
    random_value: u32,
    payload: &[u8],
    out: &mut [u8],
) -> Result<usize, EspNowError> {
    let total_len = encoded_len(version, payload.len())?;
    let buf = out.get_mut(..total_len).ok_or(EspNowError::BufferTooSmall)?;

    let header = EspNowActionHeader::new(random_value);
    let mut offset = header.encode(buf)?;

    if payload.is_empty() {
        offset += encode_single_element(version, &[], buf.get_mut(offset..).ok_or(EspNowError::BufferTooSmall)?)?;
        return Ok(offset);
    }

    for chunk in payload.chunks(ESPNOW_MAX_IE_PAYLOAD_LEN) {
        let written = encode_single_element(
            version,
            chunk,
            buf.get_mut(offset..).ok_or(EspNowError::BufferTooSmall)?,
        )?;
        offset += written;
    }

    Ok(offset)
}

/// Parse a single-element ESP-NOW Action frame body zero-copy.
///
/// Returns [`EspNowError::MultiElementFrame`] if more than one `0xDD` element
/// follows the header (for example, a v2 frame with payload > 250 bytes). Use
/// [`parse_frame_into`] to reassemble multi-element frames.
pub fn parse_frame(buf: &[u8]) -> Result<EspNowFrame<'_>, EspNowError> {
    if buf.len() < ESPNOW_MIN_FRAME_LEN {
        return Err(EspNowError::Truncated);
    }
    let header = EspNowActionHeader::parse(buf)?;
    let rest = buf
        .get(ESPNOW_ACTION_HEADER_LEN..)
        .ok_or(EspNowError::Truncated)?;
    let (elem, consumed) = parse_single_element(rest)?;
    if consumed < rest.len() {
        let trailing = rest.get(consumed..).unwrap_or(&[]);
        if trailing.first().copied() == Some(ESPNOW_ELEMENT_ID_VENDOR) {
            return Err(EspNowError::MultiElementFrame);
        }
        return Err(EspNowError::TrailingBytes);
    }
    Ok(EspNowFrame {
        header,
        version: elem.version,
        payload: elem.payload,
    })
}

/// Parse and reassemble an ESP-NOW Action frame body (single-element v1/v2 or
/// multi-element v2) into `out_payload`.
///
/// Returns `(header, version, payload_len)`. Rejects truncated, malformed,
/// version-mismatched, and oversized frames cleanly with no panics.
pub fn parse_frame_into(
    buf: &[u8],
    out_payload: &mut [u8],
) -> Result<(EspNowActionHeader, EspNowVersion, usize), EspNowError> {
    if buf.len() < ESPNOW_MIN_FRAME_LEN {
        return Err(EspNowError::Truncated);
    }
    let header = EspNowActionHeader::parse(buf)?;
    let rest = buf
        .get(ESPNOW_ACTION_HEADER_LEN..)
        .ok_or(EspNowError::Truncated)?;

    let mut iter = EspNowElementIter::new(rest);
    let mut version: Option<EspNowVersion> = None;
    let mut written: usize = 0;

    for item in &mut iter {
        let elem = item?;
        match version {
            None => version = Some(elem.version),
            Some(v) if v != elem.version => return Err(EspNowError::VersionMismatch),
            Some(_) => {}
        }
        let active_version = version.ok_or(EspNowError::NotEspNowFrame)?;
        let new_len = written
            .checked_add(elem.payload.len())
            .ok_or(EspNowError::PayloadTooLarge)?;
        if new_len > active_version.max_payload_len() {
            return Err(EspNowError::PayloadTooLarge);
        }
        let dst = out_payload
            .get_mut(written..new_len)
            .ok_or(EspNowError::BufferTooSmall)?;
        dst.copy_from_slice(elem.payload);
        written = new_len;
    }

    let final_version = version.ok_or(EspNowError::Truncated)?;
    Ok((header, final_version, written))
}

fn encode_single_element(
    version: EspNowVersion,
    payload: &[u8],
    out: &mut [u8],
) -> Result<usize, EspNowError> {
    if payload.len() > ESPNOW_MAX_IE_PAYLOAD_LEN {
        return Err(EspNowError::PayloadTooLarge);
    }
    let total = ESPNOW_IE_HEADER_LEN + payload.len();
    let dst = out.get_mut(..total).ok_or(EspNowError::BufferTooSmall)?;
    dst[0] = ESPNOW_ELEMENT_ID_VENDOR;
    dst[1] = (ESPNOW_IE_FIXED_LEN + payload.len()) as u8;
    dst[2..5].copy_from_slice(&ESPNOW_OUI);
    dst[5] = ESPNOW_TYPE;
    dst[6] = version.as_u8();
    if !payload.is_empty() {
        dst[7..total].copy_from_slice(payload);
    }
    Ok(total)
}

fn parse_single_element(buf: &[u8]) -> Result<(EspNowElement<'_>, usize), EspNowError> {
    if buf.len() < 2 {
        return Err(EspNowError::Truncated);
    }
    let elem_id = buf[0];
    if elem_id != ESPNOW_ELEMENT_ID_VENDOR {
        return Err(EspNowError::NotEspNowFrame);
    }
    let elem_len = buf[1] as usize;
    if elem_len < ESPNOW_IE_FIXED_LEN {
        return Err(EspNowError::InvalidElementLength);
    }
    let total = 2usize
        .checked_add(elem_len)
        .ok_or(EspNowError::InvalidElementLength)?;
    let elem_buf = buf.get(..total).ok_or(EspNowError::Truncated)?;

    let oui = [elem_buf[2], elem_buf[3], elem_buf[4]];
    let elem_type = elem_buf[5];
    if oui != ESPNOW_OUI || elem_type != ESPNOW_TYPE {
        return Err(EspNowError::NotEspNowFrame);
    }

    let version = EspNowVersion::from_u8(elem_buf[6])?;
    let payload = elem_buf
        .get(ESPNOW_IE_HEADER_LEN..total)
        .ok_or(EspNowError::InvalidElementLength)?;
    if payload.len() > ESPNOW_MAX_IE_PAYLOAD_LEN {
        return Err(EspNowError::PayloadTooLarge);
    }

    Ok((EspNowElement { version, payload }, total))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encode_and_parse_v1_exact_layout() {
        let payload = b"hello espnow";
        let mut buf = [0u8; ESPNOW_MAX_V1_FRAME_LEN];
        let n = encode_frame(EspNowVersion::V1, 0x1122_3344, payload, &mut buf).unwrap();
        assert_eq!(n, 8 + 7 + payload.len());
        assert_eq!(buf[0], 0x7F);
        assert_eq!(&buf[1..4], &[0x18, 0xFE, 0x34]);
        assert_eq!(&buf[4..8], &0x1122_3344u32.to_le_bytes());
        assert_eq!(buf[8], 0xDD);
        assert_eq!(buf[9], (5 + payload.len()) as u8);
        assert_eq!(&buf[10..13], &[0x18, 0xFE, 0x34]);
        assert_eq!(buf[13], 0x04);
        assert_eq!(buf[14], 1);
        assert_eq!(&buf[15..n], payload);

        let frame = parse_frame(&buf[..n]).unwrap();
        assert_eq!(frame.header.random_value, 0x1122_3344);
        assert_eq!(frame.version, EspNowVersion::V1);
        assert_eq!(frame.payload, payload);
    }

    #[test]
    fn encode_and_parse_v1_empty_and_max() {
        let mut buf = [0u8; ESPNOW_MAX_V1_FRAME_LEN];
        let n_empty = encode_frame(EspNowVersion::V1, 0, &[], &mut buf).unwrap();
        assert_eq!(n_empty, ESPNOW_MIN_FRAME_LEN);
        let frame = parse_frame(&buf[..n_empty]).unwrap();
        assert!(frame.payload.is_empty());

        let max_payload = [0xABu8; ESPNOW_V1_MAX_DATA_LEN];
        let n_max = encode_frame(EspNowVersion::V1, 99, &max_payload, &mut buf).unwrap();
        assert_eq!(n_max, ESPNOW_MAX_V1_FRAME_LEN);
        let frame_max = parse_frame(&buf[..n_max]).unwrap();
        assert_eq!(frame_max.payload, &max_payload[..]);

        let too_big = [0u8; ESPNOW_V1_MAX_DATA_LEN + 1];
        assert_eq!(
            encode_frame(EspNowVersion::V1, 1, &too_big, &mut buf),
            Err(EspNowError::PayloadTooLarge)
        );
    }

    #[test]
    fn encode_and_parse_v2_multi_ie_boundaries() {
        let mut frame_buf = [0u8; ESPNOW_MAX_V2_FRAME_LEN];
        let mut out_payload = [0u8; ESPNOW_V2_MAX_DATA_LEN];

        for len in [0usize, 1, 250, 251, 500, 501, 1470] {
            let mut src = [0u8; ESPNOW_V2_MAX_DATA_LEN];
            for (i, byte) in src[..len].iter_mut().enumerate() {
                *byte = (i & 0xFF) as u8;
            }

            let n = encode_frame(EspNowVersion::V2, len as u32, &src[..len], &mut frame_buf)
                .unwrap();
            assert_eq!(n, encoded_len(EspNowVersion::V2, len).unwrap());

            let (hdr, ver, dec_len) =
                parse_frame_into(&frame_buf[..n], &mut out_payload).unwrap();
            assert_eq!(hdr.random_value, len as u32);
            assert_eq!(ver, EspNowVersion::V2);
            assert_eq!(dec_len, len);
            assert_eq!(&out_payload[..dec_len], &src[..len]);

            if len > ESPNOW_MAX_IE_PAYLOAD_LEN {
                assert_eq!(
                    parse_frame(&frame_buf[..n]),
                    Err(EspNowError::MultiElementFrame)
                );
            } else {
                let single = parse_frame(&frame_buf[..n]).unwrap();
                assert_eq!(single.version, EspNowVersion::V2);
                assert_eq!(single.payload, &src[..len]);
            }
        }

        let too_big = [0u8; ESPNOW_V2_MAX_DATA_LEN + 1];
        assert_eq!(
            encode_frame(EspNowVersion::V2, 1, &too_big, &mut frame_buf),
            Err(EspNowError::PayloadTooLarge)
        );
    }

    #[test]
    fn reject_malformed_and_truncated_frames() {
        let mut out = [0u8; 64];
        assert_eq!(parse_frame(&[]), Err(EspNowError::Truncated));
        assert_eq!(parse_frame(&[0x7F; 14]), Err(EspNowError::Truncated));
        assert_eq!(
            parse_frame_into(&[0x7F; 14], &mut out),
            Err(EspNowError::Truncated)
        );

        let mut valid = [0u8; 32];
        let n = encode_frame(EspNowVersion::V1, 7, b"abc", &mut valid).unwrap();

        // Wrong category
        let mut bad = valid;
        bad[0] = 0x04;
        assert_eq!(parse_frame(&bad[..n]), Err(EspNowError::NotEspNowFrame));

        // Wrong action OUI
        let mut bad = valid;
        bad[1] = 0x50;
        assert_eq!(parse_frame(&bad[..n]), Err(EspNowError::NotEspNowFrame));

        // Wrong element ID
        let mut bad = valid;
        bad[8] = 0x00;
        assert_eq!(parse_frame(&bad[..n]), Err(EspNowError::NotEspNowFrame));

        // Element length too small (< 5)
        let mut bad = valid;
        bad[9] = 4;
        assert_eq!(
            parse_frame(&bad[..n]),
            Err(EspNowError::InvalidElementLength)
        );

        // Element length exceeds buffer
        let mut bad = valid;
        bad[9] = 200;
        assert_eq!(parse_frame(&bad[..n]), Err(EspNowError::Truncated));

        // Wrong element OUI
        let mut bad = valid;
        bad[10] = 0xAA;
        assert_eq!(parse_frame(&bad[..n]), Err(EspNowError::NotEspNowFrame));

        // Wrong element type
        let mut bad = valid;
        bad[13] = 0x05;
        assert_eq!(parse_frame(&bad[..n]), Err(EspNowError::NotEspNowFrame));

        // Unsupported version
        let mut bad = valid;
        bad[14] = 3;
        assert_eq!(parse_frame(&bad[..n]), Err(EspNowError::UnsupportedVersion));

        // Trailing non-IE garbage
        let mut bad = valid;
        bad[n] = 0x99;
        assert_eq!(parse_frame(&bad[..=n]), Err(EspNowError::TrailingBytes));

        // Mismatched versions across two elements
        let mut two_ie = [0u8; 64];
        let mut off = EspNowActionHeader::new(1).encode(&mut two_ie).unwrap();
        off += encode_single_element(EspNowVersion::V1, b"a", &mut two_ie[off..]).unwrap();
        off += encode_single_element(EspNowVersion::V2, b"b", &mut two_ie[off..]).unwrap();
        assert_eq!(
            parse_frame_into(&two_ie[..off], &mut out),
            Err(EspNowError::VersionMismatch)
        );

        // Two v1 elements exceeding v1 max payload (250 bytes)
        let mut v1_over = [0u8; 320];
        let mut off = EspNowActionHeader::new(1).encode(&mut v1_over).unwrap();
        off += encode_single_element(EspNowVersion::V1, &[1u8; 200], &mut v1_over[off..]).unwrap();
        off += encode_single_element(EspNowVersion::V1, &[2u8; 60], &mut v1_over[off..]).unwrap();
        let mut big_out = [0u8; 300];
        assert_eq!(
            parse_frame_into(&v1_over[..off], &mut big_out),
            Err(EspNowError::PayloadTooLarge)
        );
    }

    #[test]
    fn encode_rejects_small_output_buffer() {
        let mut tiny = [0u8; 10];
        assert_eq!(
            encode_frame(EspNowVersion::V1, 0, b"hi", &mut tiny),
            Err(EspNowError::BufferTooSmall)
        );
    }
}
