use crate::P2pError;

/// IEEE 802.11 Vendor Specific Information Element ID.
pub const P2P_VENDOR_IE_ID: u8 = 0xDD;
/// Wi-Fi Alliance OUI (`50:6F:9A`).
pub const P2P_OUI: [u8; 3] = [0x50, 0x6F, 0x9A];
/// Wi-Fi Direct (P2P) OUI type.
pub const P2P_OUI_TYPE: u8 = 0x09;
/// Vendor IE header length: ID (1) + Len (1) + OUI (3) + OUI Type (1).
pub const P2P_IE_HEADER_LEN: usize = 6;
/// Maximum P2P attribute payload bytes carried by a single Vendor IE (`255 - 4`).
pub const P2P_IE_MAX_PAYLOAD_LEN: usize = 251;

/// Parse a single P2P Vendor IE (`0xDD`, OUI `50:6F:9A`, type `0x09`) and return its attribute slice.
pub fn parse_p2p_ie(ie: &[u8]) -> Result<&[u8], P2pError> {
    let elem_id = *ie.first().ok_or(P2pError::Truncated)?;
    if elem_id != P2P_VENDOR_IE_ID {
        return Err(P2pError::InvalidElementId(elem_id));
    }
    let elem_len = *ie.get(1).ok_or(P2pError::Truncated)? as usize;
    if elem_len < 4 {
        return Err(P2pError::Truncated);
    }
    let total_len = 2usize.checked_add(elem_len).ok_or(P2pError::Truncated)?;
    let body = ie.get(2..total_len).ok_or(P2pError::Truncated)?;
    let oui = body.get(0..3).ok_or(P2pError::Truncated)?;
    let oui_type = *body.get(3).ok_or(P2pError::Truncated)?;
    if oui != P2P_OUI || oui_type != P2P_OUI_TYPE {
        return Err(P2pError::InvalidOui);
    }
    body.get(4..).ok_or(P2pError::Truncated)
}

/// Iterator yielding attribute payload slices from each P2P Vendor IE in an element stream.
pub struct P2pIeIter<'a> {
    rest: &'a [u8],
}

impl<'a> P2pIeIter<'a> {
    pub fn new(ies: &'a [u8]) -> Self {
        Self { rest: ies }
    }
}

impl<'a> Iterator for P2pIeIter<'a> {
    type Item = Result<&'a [u8], P2pError>;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            if self.rest.is_empty() {
                return None;
            }
            let elem_id = *self.rest.first()?;
            let elem_len = match self.rest.get(1) {
                Some(&len) => len as usize,
                None => {
                    self.rest = &[];
                    return Some(Err(P2pError::Truncated));
                }
            };
            let total_len = match 2usize.checked_add(elem_len) {
                Some(n) => n,
                None => {
                    self.rest = &[];
                    return Some(Err(P2pError::Truncated));
                }
            };
            let elem = match self.rest.get(..total_len) {
                Some(slice) => slice,
                None => {
                    self.rest = &[];
                    return Some(Err(P2pError::Truncated));
                }
            };
            self.rest = match self.rest.get(total_len..) {
                Some(rem) => rem,
                None => &[],
            };

            if elem_id == P2P_VENDOR_IE_ID && elem_len >= 4 {
                if let (Some(oui), Some(&oui_type), Some(payload)) =
                    (elem.get(2..5), elem.get(5), elem.get(6..))
                {
                    if oui == P2P_OUI && oui_type == P2P_OUI_TYPE {
                        return Some(Ok(payload));
                    }
                }
            }
        }
    }
}

/// Return an iterator over all P2P Vendor IE payloads in an 802.11 element buffer.
pub fn find_p2p_ies(ies: &[u8]) -> P2pIeIter<'_> {
    P2pIeIter::new(ies)
}

/// Concatenate all P2P Vendor IE payloads from `ies` into `out`.
///
/// Handles fragmented P2P attributes split across consecutive Vendor IEs.
/// Returns the number of bytes written, or `P2pError::NotFound` if no P2P IE is present.
pub fn reassemble_p2p_ies(ies: &[u8], out: &mut [u8]) -> Result<usize, P2pError> {
    let mut written = 0usize;
    let mut found = false;
    for chunk in find_p2p_ies(ies) {
        let payload = chunk?;
        found = true;
        let end = written
            .checked_add(payload.len())
            .ok_or(P2pError::BufferTooSmall)?;
        let dst = out.get_mut(written..end).ok_or(P2pError::BufferTooSmall)?;
        dst.copy_from_slice(payload);
        written = end;
    }
    if !found {
        return Err(P2pError::NotFound);
    }
    Ok(written)
}

/// Encode a single P2P Vendor IE containing `attrs` (up to `P2P_IE_MAX_PAYLOAD_LEN` bytes).
pub fn encode_p2p_ie(attrs: &[u8], out: &mut [u8]) -> Result<usize, P2pError> {
    if attrs.len() > P2P_IE_MAX_PAYLOAD_LEN {
        return Err(P2pError::BufferTooSmall);
    }
    let total = P2P_IE_HEADER_LEN
        .checked_add(attrs.len())
        .ok_or(P2pError::BufferTooSmall)?;
    let dst = out.get_mut(..total).ok_or(P2pError::BufferTooSmall)?;
    dst[0] = P2P_VENDOR_IE_ID;
    dst[1] = (4 + attrs.len()) as u8;
    dst[2..5].copy_from_slice(&P2P_OUI);
    dst[5] = P2P_OUI_TYPE;
    dst[6..total].copy_from_slice(attrs);
    Ok(total)
}

/// Encode `attrs` into one or more P2P Vendor IEs, fragmenting at `P2P_IE_MAX_PAYLOAD_LEN`.
pub fn encode_p2p_ies(attrs: &[u8], out: &mut [u8]) -> Result<usize, P2pError> {
    if attrs.is_empty() {
        return encode_p2p_ie(&[], out);
    }
    let mut written = 0usize;
    let mut offset = 0usize;
    while offset < attrs.len() {
        let remaining = attrs.len() - offset;
        let chunk_len = remaining.min(P2P_IE_MAX_PAYLOAD_LEN);
        let chunk = attrs
            .get(offset..offset + chunk_len)
            .ok_or(P2pError::Truncated)?;
        let dst = out.get_mut(written..).ok_or(P2pError::BufferTooSmall)?;
        let n = encode_p2p_ie(chunk, dst)?;
        written = written.checked_add(n).ok_or(P2pError::BufferTooSmall)?;
        offset += chunk_len;
    }
    Ok(written)
}
