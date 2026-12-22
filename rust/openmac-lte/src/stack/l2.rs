//! LTE Layer 2 protocols: MAC (TS 36.321), RLC TM/UM/AM (TS 36.322), and PDCP (TS 36.323).

use crate::stack::traits::{CipherAlgo, Direction, IntegrityAlgo, PdcpSecurity};
use crate::{LteError, LteResult};

// ---------------------------------------------------------------------------
// MAC (3GPP TS 36.321 §6.1 / §6.2)
// ---------------------------------------------------------------------------

/// Common Control Channel LCID (DL-SCH and UL-SCH).
pub const LCID_CCCH: u8 = 0;
/// Signalling Radio Bearer 1 LCID.
pub const LCID_SRB1: u8 = 1;
/// Signalling Radio Bearer 2 LCID.
pub const LCID_SRB2: u8 = 2;
/// Minimum Data Radio Bearer LCID.
pub const LCID_DRB_MIN: u8 = 3;
/// Maximum Data Radio Bearer LCID.
pub const LCID_DRB_MAX: u8 = 10;
/// UL-SCH Power Headroom Report CE LCID (1 byte).
pub const LCID_UL_PHR: u8 = 26;
/// UL-SCH C-RNTI CE LCID (2 bytes).
pub const LCID_UL_CRNTI: u8 = 27;
/// DL-SCH UE Contention Resolution Identity CE LCID (6 bytes).
pub const LCID_DL_CONTENTION_RES: u8 = 28;
/// UL-SCH Truncated BSR CE LCID (1 byte).
pub const LCID_UL_TRUNC_BSR: u8 = 28;
/// DL-SCH Timing Advance Command CE LCID (1 byte).
pub const LCID_DL_TA_CMD: u8 = 29;
/// UL-SCH Short BSR CE LCID (1 byte).
pub const LCID_UL_SHORT_BSR: u8 = 29;
/// DL-SCH DRX Command CE LCID (0 bytes).
pub const LCID_DL_DRX_CMD: u8 = 30;
/// UL-SCH Long BSR CE LCID (3 bytes).
pub const LCID_UL_LONG_BSR: u8 = 30;
/// Padding LCID (DL-SCH and UL-SCH).
pub const LCID_PADDING: u8 = 31;

/// Maximum subheaders parsed or muxed in a single MAC PDU.
pub const MAX_MAC_SDUS: usize = 8;

/// Direction for interpreting MAC control element LCIDs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MacDirection {
    DlSch,
    UlSch,
}

/// Fixed-size Timing Advance Command CE (DL-SCH LCID 29).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MacTimingAdvance {
    pub tag_id: u8,
    /// 6-bit timing advance adjustment (`0..=63`).
    pub ta: u8,
}

impl MacTimingAdvance {
    pub const fn to_byte(self) -> u8 {
        ((self.tag_id & 0x03) << 6) | (self.ta & 0x3F)
    }

    pub const fn from_byte(b: u8) -> Self {
        Self {
            tag_id: (b >> 6) & 0x03,
            ta: b & 0x3F,
        }
    }
}

/// Fixed-size Short BSR CE (UL-SCH LCID 29).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MacShortBsr {
    pub lcg_id: u8,
    /// 6-bit buffer-size table index (`0..=63`).
    pub buffer_size: u8,
}

impl MacShortBsr {
    pub const fn to_byte(self) -> u8 {
        ((self.lcg_id & 0x03) << 6) | (self.buffer_size & 0x3F)
    }

    pub const fn from_byte(b: u8) -> Self {
        Self {
            lcg_id: (b >> 6) & 0x03,
            buffer_size: b & 0x3F,
        }
    }
}

/// Fixed-size Power Headroom Report CE (UL-SCH LCID 26).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MacPhr {
    /// 6-bit headroom index (`0..=63`).
    pub ph: u8,
}

impl MacPhr {
    pub const fn to_byte(self) -> u8 {
        self.ph & 0x3F
    }

    pub const fn from_byte(b: u8) -> Self {
        Self { ph: b & 0x3F }
    }
}

/// Fixed-size Long BSR CE (UL-SCH LCID 30, four 6-bit LCG entries packed in 3 bytes).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MacLongBsr {
    pub bs: [u8; 4],
}

impl MacLongBsr {
    pub const fn to_bytes(self) -> [u8; 3] {
        let b0 = self.bs[0] & 0x3F;
        let b1 = self.bs[1] & 0x3F;
        let b2 = self.bs[2] & 0x3F;
        let b3 = self.bs[3] & 0x3F;
        [(b0 << 2) | (b1 >> 4), (b1 << 4) | (b2 >> 2), (b2 << 6) | b3]
    }

    pub const fn from_bytes(raw: [u8; 3]) -> Self {
        Self {
            bs: [
                raw[0] >> 2,
                ((raw[0] & 0x03) << 4) | (raw[1] >> 4),
                ((raw[1] & 0x0F) << 2) | (raw[2] >> 6),
                raw[2] & 0x3F,
            ],
        }
    }
}

/// One element to multiplex into or extracted from a MAC PDU.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MacSduSlice<'a> {
    pub lcid: u8,
    pub payload: &'a [u8],
}

/// Fixed-size MAC element length per TS 36.321 §6.1.2, or `None` for variable length.
fn fixed_ce_len(dir: MacDirection, lcid: u8) -> Option<usize> {
    match (dir, lcid) {
        (_, LCID_PADDING) => Some(0),
        (MacDirection::DlSch, LCID_DL_CONTENTION_RES) => Some(6),
        (MacDirection::DlSch, LCID_DL_TA_CMD) => Some(1),
        (MacDirection::DlSch, LCID_DL_DRX_CMD) => Some(0),
        (MacDirection::UlSch, LCID_UL_PHR) => Some(1),
        (MacDirection::UlSch, LCID_UL_CRNTI) => Some(2),
        (MacDirection::UlSch, LCID_UL_TRUNC_BSR) => Some(1),
        (MacDirection::UlSch, LCID_UL_SHORT_BSR) => Some(1),
        (MacDirection::UlSch, LCID_UL_LONG_BSR) => Some(3),
        _ => None,
    }
}

/// Multiplexes MAC subheaders, SDUs, CEs, and optional padding into a MAC PDU.
pub fn mac_mux_pdu(
    dir: MacDirection,
    items: &[MacSduSlice<'_>],
    padding_bytes: usize,
    out: &mut [u8],
) -> LteResult<usize> {
    if items.len() > MAX_MAC_SDUS {
        return Err(LteError::InvalidArg);
    }
    let has_trailing_pad = padding_bytes > 0;
    let total_headers = items.len() + usize::from(has_trailing_pad);
    let mut pos = 0usize;

    // Emit subheaders first.
    for (idx, item) in items.iter().enumerate() {
        if item.lcid > 31 {
            return Err(LteError::InvalidArg);
        }
        let is_last = idx + 1 == total_headers;
        let e_bit = if is_last { 0u8 } else { 1u8 };
        if pos >= out.len() {
            return Err(LteError::BufferTooSmall);
        }
        out[pos] = (e_bit << 5) | (item.lcid & 0x1F);
        pos += 1;

        if let Some(fixed) = fixed_ce_len(dir, item.lcid) {
            if item.payload.len() != fixed {
                return Err(LteError::InvalidArg);
            }
        } else if !is_last {
            if item.payload.len() < 128 {
                if pos >= out.len() {
                    return Err(LteError::BufferTooSmall);
                }
                out[pos] = item.payload.len() as u8;
                pos += 1;
            } else if item.payload.len() <= 32_767 {
                if pos + 2 > out.len() {
                    return Err(LteError::BufferTooSmall);
                }
                let l = item.payload.len() as u16;
                out[pos] = 0x80 | ((l >> 8) as u8);
                out[pos + 1] = (l & 0xFF) as u8;
                pos += 2;
            } else {
                return Err(LteError::InvalidArg);
            }
        }
    }

    if has_trailing_pad {
        if pos >= out.len() {
            return Err(LteError::BufferTooSmall);
        }
        out[pos] = LCID_PADDING;
        pos += 1;
    }

    // Emit payloads in matching subheader order.
    for item in items {
        if pos + item.payload.len() > out.len() {
            return Err(LteError::BufferTooSmall);
        }
        out[pos..pos + item.payload.len()].copy_from_slice(item.payload);
        pos += item.payload.len();
    }

    if has_trailing_pad {
        let pad_body = padding_bytes - 1;
        if pos + pad_body > out.len() {
            return Err(LteError::BufferTooSmall);
        }
        out[pos..pos + pad_body].fill(0);
        pos += pad_body;
    }

    Ok(pos)
}

/// Demultiplexes a MAC PDU into borrowed `(lcid, payload)` items, ignoring padding.
pub fn mac_demux_pdu<'a>(
    dir: MacDirection,
    pdu: &'a [u8],
    out_items: &mut [MacSduSlice<'a>; MAX_MAC_SDUS],
) -> LteResult<usize> {
    if pdu.is_empty() {
        return Err(LteError::BufferTooShort);
    }
    let mut lcids = [0u8; MAX_MAC_SDUS];
    let mut lens = [0usize; MAX_MAC_SDUS];
    let mut has_len = [false; MAX_MAC_SDUS];
    let mut count = 0usize;
    let mut pos = 0usize;

    loop {
        if pos >= pdu.len() {
            return Err(LteError::BufferTooShort);
        }
        let b0 = pdu[pos];
        pos += 1;
        let e_bit = (b0 & 0x20) != 0;
        let lcid = b0 & 0x1F;

        if count >= MAX_MAC_SDUS {
            return Err(LteError::Unsupported);
        }
        lcids[count] = lcid;
        if let Some(fixed) = fixed_ce_len(dir, lcid) {
            lens[count] = fixed;
            has_len[count] = true;
        } else if e_bit {
            if pos >= pdu.len() {
                return Err(LteError::BufferTooShort);
            }
            let l0 = pdu[pos];
            pos += 1;
            if (l0 & 0x80) == 0 {
                lens[count] = (l0 & 0x7F) as usize;
            } else {
                if pos >= pdu.len() {
                    return Err(LteError::BufferTooShort);
                }
                let l1 = pdu[pos];
                pos += 1;
                lens[count] = (((l0 & 0x7F) as usize) << 8) | (l1 as usize);
            }
            has_len[count] = true;
        }
        count += 1;
        if !e_bit {
            break;
        }
    }

    let mut out_count = 0usize;
    for i in 0..count {
        let lcid = lcids[i];
        if lcid == LCID_PADDING {
            if i + 1 == count {
                // Trailing padding consumes remaining bytes.
                pos = pdu.len();
            }
            continue;
        }
        let len = if has_len[i] {
            lens[i]
        } else {
            pdu.len().saturating_sub(pos)
        };
        if pos + len > pdu.len() {
            return Err(LteError::BufferTooShort);
        }
        out_items[out_count] = MacSduSlice {
            lcid,
            payload: &pdu[pos..pos + len],
        };
        out_count += 1;
        pos += len;
    }

    Ok(out_count)
}

/// 20-bit Random Access Response UL Grant (3GPP TS 36.213 §6.2).
///
/// Layout from MSB (bit 19) to LSB (bit 0):
/// - `hopping` (1 bit)
/// - `rb_assignment` (10 bits, RIV for `N_RB^UL <= 44`)
/// - `mcs` (4 bits, truncated `0..=15`)
/// - `tpc` (3 bits, `0..=7`)
/// - `ul_delay` (1 bit)
/// - `csi_request` (1 bit)
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RarUlGrant20 {
    pub hopping: bool,
    pub rb_assignment: u16,
    pub mcs: u8,
    pub tpc: u8,
    pub ul_delay: bool,
    pub csi_request: bool,
}

impl RarUlGrant20 {
    /// Encodes a contiguous PRB allocation `(prb_start, prb_len)` on a carrier of `n_ul_rb` PRBs
    /// into a 20-bit RAR UL grant using TS 36.213 §8.1 RIV encoding (`n_ul_rb <= 44`).
    pub fn from_alloc(
        n_ul_rb: u8,
        prb_start: u8,
        prb_len: u8,
        mcs: u8,
        tpc: u8,
        ul_delay: bool,
    ) -> LteResult<Self> {
        if n_ul_rb == 0
            || n_ul_rb > 44
            || prb_len == 0
            || (prb_start as u16) + (prb_len as u16) > (n_ul_rb as u16)
            || mcs > 15
            || tpc > 7
        {
            return Err(LteError::InvalidArg);
        }
        let l_minus_1 = (prb_len - 1) as u16;
        let n = n_ul_rb as u16;
        let rb = prb_start as u16;
        let riv = if l_minus_1 <= n / 2 {
            n * l_minus_1 + rb
        } else {
            n * (n - l_minus_1) + (n - 1 - rb)
        };
        if riv > 0x03FF {
            return Err(LteError::InvalidArg);
        }
        Ok(Self {
            hopping: false,
            rb_assignment: riv,
            mcs,
            tpc,
            ul_delay,
            csi_request: false,
        })
    }

    /// Decodes `(prb_start, prb_len)` from `rb_assignment` for a carrier of `n_ul_rb` PRBs.
    pub fn decode_alloc(self, n_ul_rb: u8) -> LteResult<(u8, u8)> {
        if n_ul_rb == 0 || n_ul_rb > 44 {
            return Err(LteError::InvalidArg);
        }
        let n = n_ul_rb as u16;
        let riv = self.rb_assignment;
        let max_riv = n * (n + 1) / 2;
        if riv >= max_riv {
            return Err(LteError::ParseError);
        }
        let q = riv / n;
        let r = riv % n;
        // Exact inverse of TS 36.213 §8.1 RIV formula.
        let (prb_start, prb_len) = if (q + r) < n {
            (r as u8, (q + 1) as u8)
        } else {
            ((n - 1 - r) as u8, (n - q + 1) as u8)
        };
        if (prb_start as u16) + (prb_len as u16) > n {
            return Err(LteError::ParseError);
        }
        Ok((prb_start, prb_len))
    }

    /// Packs the grant into its 20-bit wire representation (`0..=0x000F_FFFF`).
    pub fn to_bits(self) -> LteResult<u32> {
        if self.rb_assignment > 0x03FF || self.mcs > 15 || self.tpc > 7 {
            return Err(LteError::InvalidArg);
        }
        Ok((u32::from(self.hopping) << 19)
            | ((self.rb_assignment as u32) << 9)
            | ((self.mcs as u32) << 5)
            | ((self.tpc as u32) << 2)
            | (u32::from(self.ul_delay) << 1)
            | u32::from(self.csi_request))
    }

    /// Unpacks a 20-bit RAR UL grant wire value.
    pub fn from_bits(bits: u32) -> LteResult<Self> {
        if bits > 0x000F_FFFF {
            return Err(LteError::InvalidArg);
        }
        Ok(Self {
            hopping: ((bits >> 19) & 1) != 0,
            rb_assignment: ((bits >> 9) & 0x03FF) as u16,
            mcs: ((bits >> 5) & 0x0F) as u8,
            tpc: ((bits >> 2) & 0x07) as u8,
            ul_delay: ((bits >> 1) & 1) != 0,
            csi_request: (bits & 1) != 0,
        })
    }
}

/// Encodes a 48-bit UE Contention Resolution Identity MAC CE (`LCID = 0x1C`, TS 36.321 §6.1.3.5).
pub fn encode_contention_res_ce(ue_id_48: &[u8; 6], out: &mut [u8]) -> LteResult<usize> {
    if out.len() < 6 {
        return Err(LteError::BufferTooSmall);
    }
    out[..6].copy_from_slice(ue_id_48);
    Ok(6)
}

/// Decodes a 48-bit UE Contention Resolution Identity MAC CE (`LCID = 0x1C`, TS 36.321 §6.1.3.5).
pub fn decode_contention_res_ce(ce: &[u8]) -> LteResult<[u8; 6]> {
    if ce.len() != 6 {
        return Err(LteError::ParseError);
    }
    let mut out = [0u8; 6];
    out.copy_from_slice(ce);
    Ok(out)
}

/// Random Access Response (TS 36.321 §6.1.5 / §6.2.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MacRar {
    /// 6-bit Random Access Preamble ID (`0..=63`).
    pub rapid: u8,
    /// 11-bit Timing Advance Command (`0..=1282`).
    pub timing_advance: u16,
    /// 20-bit UL Grant.
    pub ul_grant: u32,
    /// 16-bit Temporary C-RNTI.
    pub tc_rnti: u16,
}

impl MacRar {
    /// Single-RAR MAC PDU length: 1-byte subheader + 6-byte body.
    pub const SINGLE_LEN: usize = 7;

    /// Encodes a single RAR PDU (`E=0, T=1, RAPID`, then 6-byte grant body).
    pub fn encode_single(&self, out: &mut [u8]) -> LteResult<usize> {
        if self.rapid > 63 || self.timing_advance > 0x07FF || self.ul_grant > 0x000F_FFFF {
            return Err(LteError::InvalidArg);
        }
        if out.len() < Self::SINGLE_LEN {
            return Err(LteError::BufferTooSmall);
        }
        out[0] = 0x40 | (self.rapid & 0x3F);
        out[1] = ((self.timing_advance >> 4) & 0x7F) as u8;
        out[2] = (((self.timing_advance & 0x0F) as u8) << 4) | (((self.ul_grant >> 16) & 0x0F) as u8);
        out[3] = ((self.ul_grant >> 8) & 0xFF) as u8;
        out[4] = (self.ul_grant & 0xFF) as u8;
        out[5] = ((self.tc_rnti >> 8) & 0xFF) as u8;
        out[6] = (self.tc_rnti & 0xFF) as u8;
        Ok(Self::SINGLE_LEN)
    }

    /// Parses a MAC RAR PDU and returns the entry matching `expected_rapid` (or any if `None`).
    pub fn decode_matching(pdu: &[u8], expected_rapid: Option<u8>) -> LteResult<Self> {
        let mut rapids = [0u8; MAX_MAC_SDUS];
        let mut count = 0usize;
        let mut pos = 0usize;
        let mut backoff_present = false;

        loop {
            if pos >= pdu.len() {
                return Err(LteError::BufferTooShort);
            }
            let hdr = pdu[pos];
            pos += 1;
            let e_bit = (hdr & 0x80) != 0;
            let t_bit = (hdr & 0x40) != 0;
            if !t_bit {
                // Backoff Indicator subheader only allowed once at start.
                if backoff_present || count > 0 {
                    return Err(LteError::ParseError);
                }
                backoff_present = true;
            } else {
                if count >= MAX_MAC_SDUS {
                    return Err(LteError::Unsupported);
                }
                rapids[count] = hdr & 0x3F;
                count += 1;
            }
            if !e_bit {
                break;
            }
        }

        if pdu.len() < pos + count * 6 {
            return Err(LteError::BufferTooShort);
        }
        for (i, &rapid) in rapids.iter().take(count).enumerate() {
            if expected_rapid.is_none() || expected_rapid == Some(rapid) {
                let b = &pdu[pos + i * 6..pos + (i + 1) * 6];
                let ta = (((b[0] & 0x7F) as u16) << 4) | (((b[1] >> 4) & 0x0F) as u16);
                let ul_grant = (((b[1] & 0x0F) as u32) << 16) | ((b[2] as u32) << 8) | (b[3] as u32);
                let tc_rnti = ((b[4] as u16) << 8) | (b[5] as u16);
                return Ok(Self {
                    rapid,
                    timing_advance: ta,
                    ul_grant,
                    tc_rnti,
                });
            }
        }
        Err(LteError::NotFound)
    }
}

// ---------------------------------------------------------------------------
// RLC TM / UM / AM (3GPP TS 36.322)
// ---------------------------------------------------------------------------

/// Framing Info (`FI`) bits used in RLC UM and AM headers.
pub const FI_COMPLETE: u8 = 0b00;
pub const FI_FIRST_OK_LAST_SEG: u8 = 0b01;
pub const FI_FIRST_SEG_LAST_OK: u8 = 0b10;
pub const FI_BOTH_SEG: u8 = 0b11;

/// RLC Transparent Mode passthrough (`BCCH` / `CCCH`).
#[inline]
pub fn rlc_tm_encode(sdu: &[u8], out: &mut [u8]) -> LteResult<usize> {
    if out.len() < sdu.len() {
        return Err(LteError::BufferTooSmall);
    }
    out[..sdu.len()].copy_from_slice(sdu);
    Ok(sdu.len())
}

/// RLC Transparent Mode receive passthrough.
#[inline]
pub fn rlc_tm_decode(pdu: &[u8]) -> &[u8] {
    pdu
}

/// RLC UM sequence-number width.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UmSnLen {
    Bits5,
    Bits10,
}

/// Decoded single-segment RLC UMD PDU view.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RlcUmPduView<'a> {
    pub fi: u8,
    pub sn: u16,
    pub payload: &'a [u8],
}

/// Encodes an RLC UM Data PDU (`E = 0`, single data field).
pub fn rlc_um_encode(
    sn_len: UmSnLen,
    fi: u8,
    sn: u16,
    payload: &[u8],
    out: &mut [u8],
) -> LteResult<usize> {
    match sn_len {
        UmSnLen::Bits5 => {
            if sn > 31 || fi > 3 {
                return Err(LteError::InvalidArg);
            }
            if out.len() < 1 + payload.len() {
                return Err(LteError::BufferTooSmall);
            }
            out[0] = (fi << 6) | ((sn as u8) & 0x1F);
            out[1..1 + payload.len()].copy_from_slice(payload);
            Ok(1 + payload.len())
        }
        UmSnLen::Bits10 => {
            if sn > 1023 || fi > 3 {
                return Err(LteError::InvalidArg);
            }
            if out.len() < 2 + payload.len() {
                return Err(LteError::BufferTooSmall);
            }
            out[0] = (fi << 3) | (((sn >> 8) as u8) & 0x03);
            out[1] = (sn & 0xFF) as u8;
            out[2..2 + payload.len()].copy_from_slice(payload);
            Ok(2 + payload.len())
        }
    }
}

/// Decodes an RLC UM Data PDU (`E = 0` single data field).
pub fn rlc_um_decode<'a>(sn_len: UmSnLen, pdu: &'a [u8]) -> LteResult<RlcUmPduView<'a>> {
    match sn_len {
        UmSnLen::Bits5 => {
            if pdu.is_empty() {
                return Err(LteError::BufferTooShort);
            }
            let fi = (pdu[0] >> 6) & 0x03;
            let e = (pdu[0] >> 5) & 0x01;
            if e != 0 {
                return Err(LteError::Unsupported);
            }
            let sn = (pdu[0] & 0x1F) as u16;
            Ok(RlcUmPduView {
                fi,
                sn,
                payload: &pdu[1..],
            })
        }
        UmSnLen::Bits10 => {
            if pdu.len() < 2 {
                return Err(LteError::BufferTooShort);
            }
            let fi = (pdu[0] >> 3) & 0x03;
            let e = (pdu[0] >> 2) & 0x01;
            if e != 0 {
                return Err(LteError::Unsupported);
            }
            let sn = (((pdu[0] & 0x03) as u16) << 8) | (pdu[1] as u16);
            Ok(RlcUmPduView {
                fi,
                sn,
                payload: &pdu[2..],
            })
        }
    }
}

/// Maximum NACK entries inside an RLC AM `STATUS` PDU.
pub const RLC_STATUS_MAX_NACKS: usize = 16;
/// Maximum payload bytes stored inside one RLC AM segment slot.
pub const RLC_AM_MAX_SEG_DATA: usize = 256;
/// Number of TX and RX ring slots per RLC AM entity.
pub const RLC_AM_SLOTS: usize = 16;
/// Modulo base for 10-bit RLC AM sequence numbers.
pub const RLC_AM_SN_MOD: u16 = 1024;

/// Parsed RLC AM `STATUS` control PDU (TS 36.322 §6.2.1.6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RlcStatusPdu {
    pub ack_sn: u16,
    pub nack_sns: [u16; RLC_STATUS_MAX_NACKS],
    pub nack_count: usize,
}

impl RlcStatusPdu {
    pub fn encode(&self, out: &mut [u8]) -> LteResult<usize> {
        if self.ack_sn >= RLC_AM_SN_MOD || self.nack_count > RLC_STATUS_MAX_NACKS {
            return Err(LteError::InvalidArg);
        }
        let mut w = crate::stack::uper::BitWriter::new(out);
        // D/C = 0 (control), CPT = 000 (STATUS)
        w.write_bits(0, 4)?;
        w.write_bits(self.ack_sn as u64, 10)?;
        w.write_bool(self.nack_count > 0)?;
        for i in 0..self.nack_count {
            let nack = self.nack_sns[i];
            if nack >= RLC_AM_SN_MOD {
                return Err(LteError::InvalidArg);
            }
            w.write_bits(nack as u64, 10)?;
            // E1: more NACKs follow; E2: no SOstart/SOend
            w.write_bool(i + 1 < self.nack_count)?;
            w.write_bool(false)?;
        }
        w.finish()
    }

    pub fn decode(bytes: &[u8]) -> LteResult<Self> {
        let mut r = crate::stack::uper::BitReader::new(bytes);
        let dc = r.read_bit()?;
        let cpt = r.read_bits(3)?;
        if dc || cpt != 0 {
            return Err(LteError::ParseError);
        }
        let ack_sn = r.read_bits(10)? as u16;
        let mut e1 = r.read_bool()?;
        let mut nack_sns = [0u16; RLC_STATUS_MAX_NACKS];
        let mut nack_count = 0usize;
        while e1 {
            if nack_count >= RLC_STATUS_MAX_NACKS {
                return Err(LteError::Unsupported);
            }
            let nack_sn = r.read_bits(10)? as u16;
            e1 = r.read_bool()?;
            let e2 = r.read_bool()?;
            if e2 {
                // Skip optional SOstart (15b) + SOend (15b) when present.
                let _so_start = r.read_bits(15)?;
                let _so_end = r.read_bits(15)?;
            }
            nack_sns[nack_count] = nack_sn;
            nack_count += 1;
        }
        Ok(Self {
            ack_sn,
            nack_sns,
            nack_count,
        })
    }
}

/// Returns `true` if `a` is strictly before `b` modulo 1024 inside half-window 512.
#[inline]
const fn sn_before(a: u16, b: u16) -> bool {
    let diff = b.wrapping_sub(a) & (RLC_AM_SN_MOD - 1);
    diff > 0 && diff < (RLC_AM_SN_MOD / 2)
}

#[derive(Clone, Copy)]
struct RlcAmSlot {
    occupied: bool,
    pending_tx: bool,
    sn: u16,
    fi: u8,
    poll: bool,
    len: u16,
    data: [u8; RLC_AM_MAX_SEG_DATA],
}

impl Default for RlcAmSlot {
    fn default() -> Self {
        Self {
            occupied: false,
            pending_tx: false,
            sn: 0,
            fi: FI_COMPLETE,
            poll: false,
            len: 0,
            data: [0u8; RLC_AM_MAX_SEG_DATA],
        }
    }
}

/// Fixed-capacity RLC Acknowledged Mode (10-bit SN) entity supporting
/// segmentation, reordering, reassembly, `STATUS` generation, and retransmission.
pub struct RlcAmEntity {
    vt_s: u16,
    vt_a: u16,
    vr_r: u16,
    vr_h: u16,
    reasm_sn: u16,
    status_needed: bool,
    tx_slots: [RlcAmSlot; RLC_AM_SLOTS],
    rx_slots: [RlcAmSlot; RLC_AM_SLOTS],
}

impl Default for RlcAmEntity {
    fn default() -> Self {
        Self::new()
    }
}

impl RlcAmEntity {
    pub const fn new() -> Self {
        const EMPTY: RlcAmSlot = RlcAmSlot {
            occupied: false,
            pending_tx: false,
            sn: 0,
            fi: FI_COMPLETE,
            poll: false,
            len: 0,
            data: [0u8; RLC_AM_MAX_SEG_DATA],
        };
        Self {
            vt_s: 0,
            vt_a: 0,
            vr_r: 0,
            vr_h: 0,
            reasm_sn: 0,
            status_needed: false,
            tx_slots: [EMPTY; RLC_AM_SLOTS],
            rx_slots: [EMPTY; RLC_AM_SLOTS],
        }
    }

    /// Initialises an `RlcAmEntity` in place without staging an ~8 KiB temporary on the stack.
    ///
    /// # Safety
    /// `dst` must be properly aligned, non-null, and valid for writes of `size_of::<Self>()` bytes.
    pub unsafe fn init_in_place(dst: *mut Self) {
        const _: () = assert!(FI_COMPLETE == 0);
        // SAFETY: All fields of `RlcAmEntity` and `RlcAmSlot` are integer/bool primitives where
        // zero matches `Self::new()` (`FI_COMPLETE == 0`).
        core::ptr::write_bytes(dst, 0, 1);
    }

    pub fn reset(&mut self) {
        // SAFETY: `self` is a valid exclusive mutable reference to `RlcAmEntity`.
        unsafe { Self::init_in_place(self as *mut Self) };
    }

    #[inline]
    pub fn needs_status(&self) -> bool {
        self.status_needed
    }

    pub fn has_pending_tx(&self) -> bool {
        self.tx_slots.iter().any(|s| s.occupied && s.pending_tx)
    }

    #[inline]
    pub const fn vt_s(&self) -> u16 {
        self.vt_s
    }

    #[inline]
    pub const fn vt_a(&self) -> u16 {
        self.vt_a
    }

    #[inline]
    pub const fn vr_r(&self) -> u16 {
        self.vr_r
    }

    #[inline]
    pub const fn vr_h(&self) -> u16 {
        self.vr_h
    }

    /// Returns `true` if `num_segs` contiguous TX ring slots starting at `vt_s` are unoccupied.
    pub fn has_contiguous_tx_slots(&self, num_segs: usize) -> bool {
        if num_segs > RLC_AM_SLOTS {
            return false;
        }
        for k in 0..num_segs {
            let slot_idx = ((self.vt_s as usize) + k) % RLC_AM_SLOTS;
            if self.tx_slots[slot_idx].occupied {
                return false;
            }
        }
        true
    }

    /// Segments `sdu` into queued AMD PDUs no larger than `max_pdu_bytes` (including 2-byte header).
    pub fn enqueue_sdu(&mut self, sdu: &[u8], max_pdu_bytes: usize) -> LteResult<usize> {
        if sdu.is_empty() || max_pdu_bytes < 3 {
            return Err(LteError::InvalidArg);
        }
        let max_seg = (max_pdu_bytes - 2).min(RLC_AM_MAX_SEG_DATA);
        let num_segs = sdu.len().div_ceil(max_seg);
        if !self.has_contiguous_tx_slots(num_segs) {
            return Err(LteError::BufferTooSmall);
        }

        let mut offset = 0usize;
        for seg_idx in 0..num_segs {
            let chunk_len = (sdu.len() - offset).min(max_seg);
            let is_first = seg_idx == 0;
            let is_last = seg_idx + 1 == num_segs;
            let fi = match (is_first, is_last) {
                (true, true) => FI_COMPLETE,
                (true, false) => FI_FIRST_OK_LAST_SEG,
                (false, true) => FI_FIRST_SEG_LAST_OK,
                (false, false) => FI_BOTH_SEG,
            };
            let sn = self.vt_s;
            self.vt_s = (self.vt_s + 1) & (RLC_AM_SN_MOD - 1);
            let slot_idx = (sn as usize) % RLC_AM_SLOTS;
            let slot = &mut self.tx_slots[slot_idx];
            slot.occupied = true;
            slot.pending_tx = true;
            slot.sn = sn;
            slot.fi = fi;
            slot.poll = is_last;
            slot.len = chunk_len as u16;
            slot.data[..chunk_len].copy_from_slice(&sdu[offset..offset + chunk_len]);
            offset += chunk_len;
        }
        Ok(num_segs)
    }

    /// Serialises the oldest pending AMD PDU (or retransmission) into `out`.
    /// Returns `Ok(Some((sn, byte_len)))` if a PDU was emitted.
    pub fn poll_tx(&mut self, out: &mut [u8]) -> LteResult<Option<(u16, usize)>> {
        let mut best_idx: Option<usize> = None;
        let mut best_sn = 0u16;
        for (idx, slot) in self.tx_slots.iter().enumerate() {
            if slot.occupied && slot.pending_tx {
                match best_idx {
                    None => {
                        best_idx = Some(idx);
                        best_sn = slot.sn;
                    }
                    Some(_) if sn_before(slot.sn, best_sn) => {
                        best_idx = Some(idx);
                        best_sn = slot.sn;
                    }
                    _ => {}
                }
            }
        }
        let Some(idx) = best_idx else {
            return Ok(None);
        };
        let slot = &mut self.tx_slots[idx];
        let total = 2 + slot.len as usize;
        if out.len() < total {
            return Err(LteError::BufferTooSmall);
        }
        // D/C=1, RF=0, P, FI(2), E=0, SN(10)
        out[0] = 0x80
            | (if slot.poll { 0x20 } else { 0x00 })
            | ((slot.fi & 0x03) << 3)
            | (((slot.sn >> 8) as u8) & 0x03);
        out[1] = (slot.sn & 0xFF) as u8;
        out[2..total].copy_from_slice(&slot.data[..slot.len as usize]);
        slot.pending_tx = false;
        Ok(Some((slot.sn, total)))
    }

    /// Inspects whether an RLC AM PDU is a control (`STATUS`) PDU (`D/C == 0`).
    #[inline]
    pub fn is_control_pdu(pdu: &[u8]) -> bool {
        !pdu.is_empty() && (pdu[0] & 0x80) == 0
    }

    /// Processes an incoming AMD data PDU and delivers the next in-order reassembled SDU if complete.
    pub fn receive_amd(&mut self, pdu: &[u8], out_sdu: &mut [u8]) -> LteResult<Option<usize>> {
        if pdu.len() < 2 {
            return Err(LteError::BufferTooShort);
        }
        let b0 = pdu[0];
        if (b0 & 0x80) == 0 {
            return Err(LteError::ParseError);
        }
        let rf = (b0 & 0x40) != 0;
        let poll = (b0 & 0x20) != 0;
        let fi = (b0 >> 3) & 0x03;
        let e = (b0 >> 2) & 0x01;
        if rf || e != 0 {
            return Err(LteError::Unsupported);
        }
        let sn = (((b0 & 0x03) as u16) << 8) | (pdu[1] as u16);
        let payload = &pdu[2..];
        if payload.len() > RLC_AM_MAX_SEG_DATA {
            return Err(LteError::BufferTooSmall);
        }

        // Ignore duplicates already delivered below `vr_r`.
        if sn_before(sn, self.vr_r) {
            if poll {
                self.status_needed = true;
            }
            return Ok(None);
        }
        let dist_from_reasm = sn.wrapping_sub(self.reasm_sn) & (RLC_AM_SN_MOD - 1);
        if dist_from_reasm >= RLC_AM_SLOTS as u16 {
            return Err(LteError::BufferTooSmall);
        }

        let slot_idx = (sn as usize) % RLC_AM_SLOTS;
        if !self.rx_slots[slot_idx].occupied || self.rx_slots[slot_idx].sn != sn {
            let slot = &mut self.rx_slots[slot_idx];
            slot.occupied = true;
            slot.sn = sn;
            slot.fi = fi;
            slot.poll = poll;
            slot.len = payload.len() as u16;
            slot.data[..payload.len()].copy_from_slice(payload);
        }

        // Track highest received SN + 1 and advance contiguous `vr_r`.
        let sn_plus_1 = (sn + 1) & (RLC_AM_SN_MOD - 1);
        if self.vr_h == sn || sn_before(self.vr_h, sn_plus_1) {
            if sn != self.vr_r && self.vr_r == self.vr_h {
                self.status_needed = true;
            }
            self.vr_h = sn_plus_1;
        }
        while self.rx_slots[(self.vr_r as usize) % RLC_AM_SLOTS].occupied
            && self.rx_slots[(self.vr_r as usize) % RLC_AM_SLOTS].sn == self.vr_r
        {
            self.vr_r = (self.vr_r + 1) & (RLC_AM_SN_MOD - 1);
        }
        if poll || self.vr_r != self.vr_h {
            self.status_needed = true;
        }

        self.drain_reassembled(out_sdu)
    }

    /// Drains the next complete in-order SDU from the reordering buffer, if ready.
    pub fn drain_reassembled(&mut self, out_sdu: &mut [u8]) -> LteResult<Option<usize>> {
        let mut cursor = self.reasm_sn;
        let mut total_len = 0usize;
        let mut seg_count = 0usize;

        while cursor != self.vr_r && seg_count < RLC_AM_SLOTS {
            let slot = &self.rx_slots[(cursor as usize) % RLC_AM_SLOTS];
            if !slot.occupied || slot.sn != cursor {
                return Ok(None);
            }
            let seg_len = slot.len as usize;
            if total_len + seg_len > out_sdu.len() {
                return Err(LteError::BufferTooSmall);
            }
            out_sdu[total_len..total_len + seg_len].copy_from_slice(&slot.data[..seg_len]);
            total_len += seg_len;
            seg_count += 1;

            let ends_sdu = matches!(slot.fi, FI_COMPLETE | FI_FIRST_SEG_LAST_OK);
            let next = (cursor + 1) & (RLC_AM_SN_MOD - 1);
            if ends_sdu {
                // Clear consumed slots and advance `reasm_sn`.
                let mut clear_sn = self.reasm_sn;
                for _ in 0..seg_count {
                    self.rx_slots[(clear_sn as usize) % RLC_AM_SLOTS].occupied = false;
                    clear_sn = (clear_sn + 1) & (RLC_AM_SN_MOD - 1);
                }
                self.reasm_sn = next;
                return Ok(Some(total_len));
            }
            cursor = next;
        }

        Ok(None)
    }

    /// Builds a `STATUS` PDU if requested by polling or gap detection.
    pub fn build_status_pdu(&mut self, out: &mut [u8]) -> LteResult<Option<usize>> {
        if !self.status_needed {
            return Ok(None);
        }
        let mut status = RlcStatusPdu {
            ack_sn: self.vr_h,
            nack_sns: [0u16; RLC_STATUS_MAX_NACKS],
            nack_count: 0,
        };
        let mut sn = self.vr_r;
        while sn != self.vr_h {
            let slot = &self.rx_slots[(sn as usize) % RLC_AM_SLOTS];
            if !slot.occupied || slot.sn != sn {
                if status.nack_count >= RLC_STATUS_MAX_NACKS {
                    break;
                }
                status.nack_sns[status.nack_count] = sn;
                status.nack_count += 1;
            }
            sn = (sn + 1) & (RLC_AM_SN_MOD - 1);
        }
        let written = status.encode(out)?;
        self.status_needed = false;
        Ok(Some(written))
    }

    /// Processes a peer `STATUS` PDU, freeing ACKed slots and scheduling NACKed retransmissions.
    /// Returns the number of segments queued for retransmission.
    pub fn process_status_pdu(&mut self, pdu: &[u8]) -> LteResult<usize> {
        let status = RlcStatusPdu::decode(pdu)?;
        let mut retx_count = 0usize;
        for slot in &mut self.tx_slots {
            if !slot.occupied {
                continue;
            }
            if !sn_before(slot.sn, status.ack_sn) {
                continue;
            }
            let is_nacked = status.nack_sns[..status.nack_count].contains(&slot.sn);
            if is_nacked {
                slot.pending_tx = true;
                slot.poll = true;
                retx_count += 1;
            } else {
                slot.occupied = false;
                slot.pending_tx = false;
            }
        }
        // Advance `vt_a` to the lowest still-occupied SN, or `vt_s` if all ACKed.
        let mut new_vt_a = self.vt_s;
        for slot in &self.tx_slots {
            if slot.occupied && sn_before(slot.sn, new_vt_a) {
                new_vt_a = slot.sn;
            }
        }
        self.vt_a = new_vt_a;
        Ok(retx_count)
    }
}

// ---------------------------------------------------------------------------
// PDCP SRB & DRB (3GPP TS 36.323)
// ---------------------------------------------------------------------------

/// Maximum SRB PDCP working frame size for contiguous `EIA2` input (`1 + sdu + 4`).
const PDCP_SRB_WORK_MAX: usize = 512;

/// PDCP entity for Signalling Radio Bearers (`SRB1`/`SRB2`): 5-bit SN + 32-bit `MAC-I`.
pub struct PdcpSrbEntity {
    /// Zero-based bearer ID passed to `EEA2`/`EIA2` (`srb_id - 1`).
    bearer: u8,
    tx_sn: u8,
    tx_hfn: u32,
    rx_next_sn: u8,
    rx_hfn: u32,
    integrity_active: bool,
    tx_cipher_active: bool,
    rx_cipher_active: bool,
    cipher_algo: CipherAlgo,
    integrity_algo: IntegrityAlgo,
}

impl PdcpSrbEntity {
    pub const fn new(srb_id: u8) -> Self {
        Self {
            bearer: srb_id.saturating_sub(1) & 0x1F,
            tx_sn: 0,
            tx_hfn: 0,
            rx_next_sn: 0,
            rx_hfn: 0,
            integrity_active: false,
            tx_cipher_active: false,
            rx_cipher_active: false,
            cipher_algo: CipherAlgo::Eea2,
            integrity_algo: IntegrityAlgo::Eia2,
        }
    }

    pub fn reset(&mut self) {
        self.tx_sn = 0;
        self.tx_hfn = 0;
        self.rx_next_sn = 0;
        self.rx_hfn = 0;
        self.integrity_active = false;
        self.tx_cipher_active = false;
        self.rx_cipher_active = false;
        self.cipher_algo = CipherAlgo::Eea2;
        self.integrity_algo = IntegrityAlgo::Eia2;
    }

    /// Configures the negotiated AS ciphering and integrity algorithms (`EEA0`/`EEA2`, `EIA0`/`EIA2`).
    pub fn set_algorithms(&mut self, cipher: CipherAlgo, integrity: IntegrityAlgo) {
        self.cipher_algo = cipher;
        self.integrity_algo = integrity;
    }

    #[inline]
    pub const fn cipher_algo(&self) -> CipherAlgo {
        self.cipher_algo
    }

    #[inline]
    pub const fn integrity_algo(&self) -> IntegrityAlgo {
        self.integrity_algo
    }

    pub fn set_integrity(&mut self, active: bool) {
        self.integrity_active = active;
    }

    pub fn enable_integrity(&mut self) {
        self.integrity_active = true;
    }

    pub fn enable_cipher(&mut self) {
        self.tx_cipher_active = true;
        self.rx_cipher_active = true;
    }

    pub fn enable_tx_cipher(&mut self) {
        self.tx_cipher_active = true;
    }

    pub fn enable_rx_cipher(&mut self) {
        self.rx_cipher_active = true;
    }

    #[inline]
    pub const fn is_integrity_active(&self) -> bool {
        self.integrity_active
    }

    #[inline]
    pub const fn is_tx_cipher_active(&self) -> bool {
        self.tx_cipher_active
    }

    #[inline]
    pub const fn is_rx_cipher_active(&self) -> bool {
        self.rx_cipher_active
    }

    #[inline]
    pub const fn tx_count(&self) -> u32 {
        (self.tx_hfn << 5) | (self.tx_sn as u32)
    }

    #[inline]
    pub const fn rx_count(&self) -> u32 {
        (self.rx_hfn << 5) | (self.rx_next_sn as u32)
    }

    /// Sets the TX/RX HFNs explicitly (useful for rollover testing and reestablishment).
    pub fn set_hfns(&mut self, tx_hfn: u32, rx_hfn: u32) {
        self.tx_hfn = tx_hfn & 0x07FF_FFFF;
        self.rx_hfn = rx_hfn & 0x07FF_FFFF;
    }

    /// Encodes an SRB PDCP PDU: `[5-bit SN] [payload] [32-bit MAC-I]`.
    /// Per TS 36.323 §5.7, `MAC-I` covers `(header || plaintext_sdu)`, then `(sdu || MAC-I)` is ciphered.
    pub fn tx_protect<P: PdcpSecurity>(
        &mut self,
        sdu: &[u8],
        direction: Direction,
        k_rrc_enc: &[u8; 16],
        k_rrc_int: &[u8; 16],
        sec: &P,
        out: &mut [u8],
    ) -> LteResult<usize> {
        let total = 1 + sdu.len() + 4;
        if out.len() < total {
            return Err(LteError::BufferTooSmall);
        }
        let sn = self.tx_sn;
        let count = (self.tx_hfn << 5) | (sn as u32);
        out[0] = sn & 0x1F;
        out[1..1 + sdu.len()].copy_from_slice(sdu);
        let mac_i = if self.integrity_active {
            match self.integrity_algo {
                IntegrityAlgo::Eia0 => [0u8; 4],
                IntegrityAlgo::Eia2 => {
                    sec.mac_eia2(count, self.bearer, direction, k_rrc_int, &out[..1 + sdu.len()])?
                }
                IntegrityAlgo::Eia1 | IntegrityAlgo::Eia3 => return Err(LteError::Unsupported),
            }
        } else {
            [0u8; 4]
        };
        out[1 + sdu.len()..total].copy_from_slice(&mac_i);
        if self.tx_cipher_active {
            match self.cipher_algo {
                CipherAlgo::Eea0 => {}
                CipherAlgo::Eea2 => {
                    sec.crypt_eea2(count, self.bearer, direction, k_rrc_enc, &mut out[1..total])?;
                }
                CipherAlgo::Eea1 | CipherAlgo::Eea3 => return Err(LteError::Unsupported),
            }
        }
        if self.tx_sn == 31 {
            self.tx_sn = 0;
            self.tx_hfn = (self.tx_hfn + 1) & 0x07FF_FFFF;
        } else {
            self.tx_sn += 1;
        }
        Ok(total)
    }

    /// Deciphers and verifies an SRB PDCP PDU, returning the plaintext SDU length.
    /// Rejects invalid `MAC-I` with `LteError::AuthFailed` without advancing `COUNT`.
    pub fn rx_unprotect<P: PdcpSecurity>(
        &mut self,
        pdu: &[u8],
        direction: Direction,
        k_rrc_enc: &[u8; 16],
        k_rrc_int: &[u8; 16],
        sec: &P,
        out_sdu: &mut [u8],
    ) -> LteResult<usize> {
        if pdu.len() < 5 {
            return Err(LteError::BufferTooShort);
        }
        if pdu.len() > PDCP_SRB_WORK_MAX {
            return Err(LteError::BufferTooSmall);
        }
        let sn = pdu[0] & 0x1F;
        let data_len = pdu.len() - 1;
        let sdu_len = data_len - 4;
        if out_sdu.len() < sdu_len {
            return Err(LteError::BufferTooSmall);
        }

        // Candidate HFN wrap detection (TS 36.323 §5.1.2.2).
        let mut cand_hfn = self.rx_hfn;
        if sn < self.rx_next_sn && (self.rx_next_sn - sn) >= 16 {
            cand_hfn = (cand_hfn + 1) & 0x07FF_FFFF;
        } else if sn > self.rx_next_sn && (sn - self.rx_next_sn) > 16 && cand_hfn > 0 {
            cand_hfn -= 1;
        }
        let count = (cand_hfn << 5) | (sn as u32);

        let mut work = [0u8; PDCP_SRB_WORK_MAX];
        work[..pdu.len()].copy_from_slice(pdu);
        if self.rx_cipher_active {
            match self.cipher_algo {
                CipherAlgo::Eea0 => {}
                CipherAlgo::Eea2 => {
                    sec.crypt_eea2(
                        count,
                        self.bearer,
                        direction,
                        k_rrc_enc,
                        &mut work[1..pdu.len()],
                    )?;
                }
                CipherAlgo::Eea1 | CipherAlgo::Eea3 => return Err(LteError::Unsupported),
            }
        }
        if self.integrity_active {
            match self.integrity_algo {
                IntegrityAlgo::Eia0 => {
                    // Null integrity (TS 36.323 §5.7): zero MAC-I / pass-through.
                }
                IntegrityAlgo::Eia2 => {
                    let expected = sec.mac_eia2(
                        count,
                        self.bearer,
                        direction,
                        k_rrc_int,
                        &work[..1 + sdu_len],
                    )?;
                    let recv_mac = &work[1 + sdu_len..pdu.len()];
                    // Constant-time 4-byte comparison.
                    let mut diff = 0u8;
                    for i in 0..4 {
                        diff |= expected[i] ^ recv_mac[i];
                    }
                    if diff != 0 {
                        return Err(LteError::AuthFailed);
                    }
                }
                IntegrityAlgo::Eia1 | IntegrityAlgo::Eia3 => return Err(LteError::Unsupported),
            }
        }

        out_sdu[..sdu_len].copy_from_slice(&work[1..1 + sdu_len]);
        self.rx_hfn = cand_hfn;
        if sn == 31 {
            self.rx_next_sn = 0;
            self.rx_hfn = (self.rx_hfn + 1) & 0x07FF_FFFF;
        } else {
            self.rx_next_sn = sn + 1;
        }
        Ok(sdu_len)
    }
}

/// PDCP DRB sequence-number length (TS 36.323 §6.2.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DrbSnLen {
    Bits7,
    Bits12,
}

impl DrbSnLen {
    #[inline]
    const fn bits(self) -> u32 {
        match self {
            Self::Bits7 => 7,
            Self::Bits12 => 12,
        }
    }

    #[inline]
    const fn modulus(self) -> u16 {
        match self {
            Self::Bits7 => 128,
            Self::Bits12 => 4096,
        }
    }
}

/// PDCP entity for Data Radio Bearers (`DRB1..`): 7- or 12-bit SN, unframed IPv4 payload.
pub struct PdcpDrbEntity {
    bearer: u8,
    sn_len: DrbSnLen,
    tx_sn: u16,
    tx_hfn: u32,
    rx_next_sn: u16,
    rx_hfn: u32,
    cipher_active: bool,
    cipher_algo: CipherAlgo,
}

impl PdcpDrbEntity {
    pub const fn new(drb_id: u8, sn_len: DrbSnLen) -> Self {
        Self {
            bearer: drb_id.saturating_sub(1) & 0x1F,
            sn_len,
            tx_sn: 0,
            tx_hfn: 0,
            rx_next_sn: 0,
            rx_hfn: 0,
            cipher_active: false,
            cipher_algo: CipherAlgo::Eea2,
        }
    }

    pub fn configure(&mut self, drb_id: u8, sn_len: DrbSnLen) {
        self.bearer = drb_id.saturating_sub(1) & 0x1F;
        self.sn_len = sn_len;
        self.tx_sn = 0;
        self.tx_hfn = 0;
        self.rx_next_sn = 0;
        self.rx_hfn = 0;
    }

    /// Configures the negotiated user-plane ciphering algorithm (`EEA0`/`EEA2`).
    pub fn set_cipher_algo(&mut self, cipher: CipherAlgo) {
        self.cipher_algo = cipher;
    }

    #[inline]
    pub const fn cipher_algo(&self) -> CipherAlgo {
        self.cipher_algo
    }

    pub fn enable_cipher(&mut self) {
        self.cipher_active = true;
    }

    #[inline]
    pub const fn tx_count(&self) -> u32 {
        (self.tx_hfn << self.sn_len.bits()) | (self.tx_sn as u32)
    }

    #[inline]
    pub const fn rx_count(&self) -> u32 {
        (self.rx_hfn << self.sn_len.bits()) | (self.rx_next_sn as u32)
    }

    pub fn set_hfns(&mut self, tx_hfn: u32, rx_hfn: u32) {
        let mask = (1u32 << (32 - self.sn_len.bits())) - 1;
        self.tx_hfn = tx_hfn & mask;
        self.rx_hfn = rx_hfn & mask;
    }

    /// Encodes and optionally ciphers an IPv4 packet as a DRB PDCP Data PDU.
    pub fn tx_protect<P: PdcpSecurity>(
        &mut self,
        ipv4_packet: &[u8],
        direction: Direction,
        k_up_enc: &[u8; 16],
        sec: &P,
        out: &mut [u8],
    ) -> LteResult<usize> {
        let hdr_len = match self.sn_len {
            DrbSnLen::Bits7 => 1,
            DrbSnLen::Bits12 => 2,
        };
        let total = hdr_len + ipv4_packet.len();
        if out.len() < total {
            return Err(LteError::BufferTooSmall);
        }
        let sn = self.tx_sn;
        let bits = self.sn_len.bits();
        let count = (self.tx_hfn << bits) | (sn as u32);
        match self.sn_len {
            DrbSnLen::Bits7 => {
                out[0] = 0x80 | ((sn as u8) & 0x7F);
            }
            DrbSnLen::Bits12 => {
                out[0] = 0x80 | (((sn >> 8) as u8) & 0x0F);
                out[1] = (sn & 0xFF) as u8;
            }
        }
        out[hdr_len..total].copy_from_slice(ipv4_packet);
        if self.cipher_active {
            match self.cipher_algo {
                CipherAlgo::Eea0 => {}
                CipherAlgo::Eea2 => {
                    sec.crypt_eea2(
                        count,
                        self.bearer,
                        direction,
                        k_up_enc,
                        &mut out[hdr_len..total],
                    )?;
                }
                CipherAlgo::Eea1 | CipherAlgo::Eea3 => return Err(LteError::Unsupported),
            }
        }
        let modulus = self.sn_len.modulus();
        if self.tx_sn + 1 == modulus {
            self.tx_sn = 0;
            let mask = (1u32 << (32 - bits)) - 1;
            self.tx_hfn = (self.tx_hfn + 1) & mask;
        } else {
            self.tx_sn += 1;
        }
        Ok(total)
    }

    /// Deciphers a DRB PDCP Data PDU into `out_ipv4`, returning the IPv4 byte length.
    pub fn rx_unprotect<P: PdcpSecurity>(
        &mut self,
        pdu: &[u8],
        direction: Direction,
        k_up_enc: &[u8; 16],
        sec: &P,
        out_ipv4: &mut [u8],
    ) -> LteResult<usize> {
        let (hdr_len, sn) = match self.sn_len {
            DrbSnLen::Bits7 => {
                if pdu.is_empty() {
                    return Err(LteError::BufferTooShort);
                }
                if (pdu[0] & 0x80) == 0 {
                    return Err(LteError::ParseError);
                }
                (1usize, (pdu[0] & 0x7F) as u16)
            }
            DrbSnLen::Bits12 => {
                if pdu.len() < 2 {
                    return Err(LteError::BufferTooShort);
                }
                if (pdu[0] & 0x80) == 0 {
                    return Err(LteError::ParseError);
                }
                (2usize, (((pdu[0] & 0x0F) as u16) << 8) | (pdu[1] as u16))
            }
        };
        let payload_len = pdu.len() - hdr_len;
        if out_ipv4.len() < payload_len {
            return Err(LteError::BufferTooSmall);
        }

        let bits = self.sn_len.bits();
        let modulus = self.sn_len.modulus();
        let half = modulus / 2;
        let hfn_mask = (1u32 << (32 - bits)) - 1;
        let mut cand_hfn = self.rx_hfn;
        if sn < self.rx_next_sn && (self.rx_next_sn - sn) >= half {
            cand_hfn = (cand_hfn + 1) & hfn_mask;
        } else if sn > self.rx_next_sn && (sn - self.rx_next_sn) > half && cand_hfn > 0 {
            cand_hfn -= 1;
        }
        let count = (cand_hfn << bits) | (sn as u32);
        out_ipv4[..payload_len].copy_from_slice(&pdu[hdr_len..]);
        if self.cipher_active {
            match self.cipher_algo {
                CipherAlgo::Eea0 => {}
                CipherAlgo::Eea2 => {
                    sec.crypt_eea2(
                        count,
                        self.bearer,
                        direction,
                        k_up_enc,
                        &mut out_ipv4[..payload_len],
                    )?;
                }
                CipherAlgo::Eea1 | CipherAlgo::Eea3 => return Err(LteError::Unsupported),
            }
        }
        self.rx_hfn = cand_hfn;
        if sn + 1 == modulus {
            self.rx_next_sn = 0;
            self.rx_hfn = (self.rx_hfn + 1) & hfn_mask;
        } else {
            self.rx_next_sn = sn + 1;
        }
        Ok(payload_len)
    }
}
