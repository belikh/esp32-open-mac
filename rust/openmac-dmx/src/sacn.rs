//! Streaming ACN (ANSI E1.31-2018, "sACN") data packets and source arbitration.
//!
//! Layout of a data packet (offsets in bytes; all multi-byte fields big endian):
//!
//! | Offset | Size | Field |
//! |---|---|---|
//! | 0 | 2 | preamble size `0x0010` |
//! | 2 | 2 | postamble size `0x0000` |
//! | 4 | 12 | `ASC-E1.17\0\0\0` |
//! | 16 | 2 | root flags and length (`0x7000 \| (len - 16)`) |
//! | 18 | 4 | root vector `0x00000004` |
//! | 22 | 16 | CID |
//! | 38 | 2 | framing flags and length (`0x7000 \| (len - 38)`) |
//! | 40 | 4 | framing vector `0x00000002` |
//! | 44 | 64 | source name |
//! | 108 | 1 | priority (`0..=200`) |
//! | 109 | 2 | synchronisation address |
//! | 111 | 1 | sequence number |
//! | 112 | 1 | options (`0x80` preview, `0x40` stream terminated, `0x20` force sync) |
//! | 113 | 2 | universe |
//! | 115 | 2 | DMP flags and length (`0x7000 \| (len - 115)`) |
//! | 117 | 1 | DMP vector `0x02` |
//! | 118 | 1 | address and data type `0xA1` |
//! | 119 | 2 | first property address `0x0000` |
//! | 121 | 2 | address increment `0x0001` |
//! | 123 | 2 | property value count (`1..=513`) |
//! | 125 | 1 | DMX start code |
//! | 126 | n | slot data (`count - 1` bytes) |

use crate::{DmxError, Result};

/// UDP port used by sACN.
pub const SACN_PORT: u16 = 5568;
/// Bytes preceding the slot data (including the start code).
pub const SACN_HEADER_LEN: usize = 126;
/// Largest possible data packet.
pub const SACN_MAX_PACKET_LEN: usize = SACN_HEADER_LEN + 512;
/// Highest priority a source may use.
pub const SACN_MAX_PRIORITY: u8 = 200;
/// Default source priority.
pub const SACN_DEFAULT_PRIORITY: u8 = 100;
/// Highest data universe.
pub const SACN_MAX_UNIVERSE: u16 = 63999;
/// Universe reserved for universe discovery.
pub const SACN_DISCOVERY_UNIVERSE: u16 = 64214;
/// A source is retired this long after its last packet.
pub const SACN_SOURCE_TIMEOUT_MS: u32 = 2500;

/// Options flag: data is for preview only (for example a lighting designer's visualiser).
pub const OPT_PREVIEW: u8 = 0x80;
/// Options flag: the source is terminating this stream.
pub const OPT_STREAM_TERMINATED: u8 = 0x40;
/// Options flag: force synchronisation.
pub const OPT_FORCE_SYNC: u8 = 0x20;

const ACN_PACKET_ID: [u8; 12] = *b"ASC-E1.17\0\0\0";
const ROOT_VECTOR: u32 = 0x0000_0004;
const FRAMING_VECTOR: u32 = 0x0000_0002;
const DMP_VECTOR: u8 = 0x02;
const DMP_ADDR_TYPE: u8 = 0xA1;

/// IPv4 multicast group for `universe`: `239.255.<hi>.<lo>`. The discovery universe is allowed.
pub const fn sacn_ipv4_multicast(universe: u16) -> Result<[u8; 4]> {
    if !universe_ok(universe, true) {
        return Err(DmxError::InvalidUniverse);
    }
    Ok([239, 255, (universe >> 8) as u8, universe as u8])
}

/// IPv6 multicast group for `universe`: `FF18::83:0:0:<universe>`. The discovery universe is
/// allowed.
pub const fn sacn_ipv6_multicast(universe: u16) -> Result<[u8; 16]> {
    if !universe_ok(universe, true) {
        return Err(DmxError::InvalidUniverse);
    }
    let mut a = [0u8; 16];
    a[0] = 0xFF;
    a[1] = 0x18;
    a[9] = 0x83;
    a[14] = (universe >> 8) as u8;
    a[15] = universe as u8;
    Ok(a)
}

const fn universe_ok(universe: u16, allow_discovery: bool) -> bool {
    (universe >= 1 && universe <= SACN_MAX_UNIVERSE)
        || (allow_discovery && universe == SACN_DISCOVERY_UNIVERSE)
}

/// Fixed fields of a data packet, excluding the slot bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SacnHeader {
    pub cid: [u8; 16],
    /// UTF-8, NUL padded.
    pub source_name: [u8; 64],
    pub priority: u8,
    pub sync_address: u16,
    pub sequence: u8,
    pub options: u8,
    pub universe: u16,
    pub start_code: u8,
    /// Number of data slots that follow the start code (`1..=512`).
    pub slot_count: u16,
}

impl SacnHeader {
    /// A header with default priority, no sync, start code 0 and `name` truncated to 63 bytes.
    pub fn new(cid: [u8; 16], name: &str, universe: u16, slot_count: u16) -> Self {
        let mut source_name = [0u8; 64];
        let bytes = name.as_bytes();
        // Truncate on a character boundary so the field stays valid UTF-8.
        let mut n = bytes.len().min(63);
        while n > 0 && !name.is_char_boundary(n) {
            n -= 1;
        }
        source_name[..n].copy_from_slice(&bytes[..n]);
        Self {
            cid,
            source_name,
            priority: SACN_DEFAULT_PRIORITY,
            sync_address: 0,
            sequence: 0,
            options: 0,
            universe,
            start_code: 0,
            slot_count,
        }
    }

    pub const fn preview(&self) -> bool {
        self.options & OPT_PREVIEW != 0
    }

    pub const fn stream_terminated(&self) -> bool {
        self.options & OPT_STREAM_TERMINATED != 0
    }

    /// The source name up to the first NUL, if it is valid UTF-8.
    pub fn source_name_str(&self) -> Option<&str> {
        let end = self.source_name.iter().position(|&b| b == 0).unwrap_or(64);
        core::str::from_utf8(&self.source_name[..end]).ok()
    }

    fn validate(&self) -> Result<()> {
        if !universe_ok(self.universe, false) {
            return Err(DmxError::InvalidUniverse);
        }
        if self.priority > SACN_MAX_PRIORITY {
            return Err(DmxError::InvalidPriority);
        }
        if self.slot_count == 0 || self.slot_count > 512 {
            return Err(DmxError::InvalidSlotCount);
        }
        Ok(())
    }
}

fn be16(buf: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([buf[at], buf[at + 1]])
}

fn be32(buf: &[u8], at: usize) -> u32 {
    u32::from_be_bytes([buf[at], buf[at + 1], buf[at + 2], buf[at + 3]])
}

/// Encode a data packet; `slots.len()` must equal `header.slot_count`. Returns the bytes written.
pub fn encode_data_packet(header: &SacnHeader, slots: &[u8], out: &mut [u8]) -> Result<usize> {
    header.validate()?;
    if slots.len() != header.slot_count as usize {
        return Err(DmxError::InvalidSlotCount);
    }
    let total = SACN_HEADER_LEN + slots.len();
    if out.len() < total {
        return Err(DmxError::BufferTooSmall);
    }
    let out = &mut out[..total];
    out[0..2].copy_from_slice(&0x0010u16.to_be_bytes());
    out[2..4].copy_from_slice(&0u16.to_be_bytes());
    out[4..16].copy_from_slice(&ACN_PACKET_ID);
    out[16..18].copy_from_slice(&(0x7000 | (total - 16) as u16).to_be_bytes());
    out[18..22].copy_from_slice(&ROOT_VECTOR.to_be_bytes());
    out[22..38].copy_from_slice(&header.cid);
    out[38..40].copy_from_slice(&(0x7000 | (total - 38) as u16).to_be_bytes());
    out[40..44].copy_from_slice(&FRAMING_VECTOR.to_be_bytes());
    out[44..108].copy_from_slice(&header.source_name);
    out[108] = header.priority;
    out[109..111].copy_from_slice(&header.sync_address.to_be_bytes());
    out[111] = header.sequence;
    out[112] = header.options;
    out[113..115].copy_from_slice(&header.universe.to_be_bytes());
    out[115..117].copy_from_slice(&(0x7000 | (total - 115) as u16).to_be_bytes());
    out[117] = DMP_VECTOR;
    out[118] = DMP_ADDR_TYPE;
    out[119..121].copy_from_slice(&0u16.to_be_bytes());
    out[121..123].copy_from_slice(&1u16.to_be_bytes());
    out[123..125].copy_from_slice(&(header.slot_count + 1).to_be_bytes());
    out[125] = header.start_code;
    out[126..].copy_from_slice(slots);
    Ok(total)
}

/// `encode_data_packet` into a freshly allocated vector.
#[cfg(feature = "alloc")]
pub fn encode_data_packet_vec(header: &SacnHeader, slots: &[u8]) -> Result<alloc::vec::Vec<u8>> {
    let mut v = alloc::vec![0u8; SACN_HEADER_LEN + slots.len()];
    let n = encode_data_packet(header, slots, &mut v)?;
    v.truncate(n);
    Ok(v)
}

/// Decode and validate a data packet. Returns the header and a view of the slot bytes.
pub fn decode_data_packet(buf: &[u8]) -> Result<(SacnHeader, &[u8])> {
    if buf.len() < SACN_HEADER_LEN {
        return Err(DmxError::Truncated);
    }
    if be16(buf, 0) != 0x0010 || be16(buf, 2) != 0 || buf[4..16] != ACN_PACKET_ID {
        return Err(DmxError::BadMagic);
    }
    if be32(buf, 18) != ROOT_VECTOR || be32(buf, 40) != FRAMING_VECTOR || buf[117] != DMP_VECTOR {
        return Err(DmxError::BadVector);
    }
    if buf[118] != DMP_ADDR_TYPE || be16(buf, 119) != 0 || be16(buf, 121) != 1 {
        return Err(DmxError::BadVector);
    }
    let count = be16(buf, 123);
    if count == 0 || count > 513 {
        return Err(DmxError::InvalidSlotCount);
    }
    let total = 125 + count as usize;
    if buf.len() < total {
        return Err(DmxError::Truncated);
    }
    // Every PDU length must agree with the property count (flags nibble 0x7).
    if be16(buf, 16) != 0x7000 | (total - 16) as u16
        || be16(buf, 38) != 0x7000 | (total - 38) as u16
        || be16(buf, 115) != 0x7000 | (total - 115) as u16
    {
        return Err(DmxError::BadLength);
    }
    let mut cid = [0u8; 16];
    cid.copy_from_slice(&buf[22..38]);
    let mut source_name = [0u8; 64];
    source_name.copy_from_slice(&buf[44..108]);
    let header = SacnHeader {
        cid,
        source_name,
        priority: buf[108],
        sync_address: be16(buf, 109),
        sequence: buf[111],
        options: buf[112],
        universe: be16(buf, 113),
        start_code: buf[125],
        slot_count: count - 1,
    };
    if !universe_ok(header.universe, false) {
        return Err(DmxError::InvalidUniverse);
    }
    if header.priority > SACN_MAX_PRIORITY {
        return Err(DmxError::InvalidPriority);
    }
    if header.slot_count == 0 {
        // A start code with no slots carries nothing to arbitrate.
        return Err(DmxError::InvalidSlotCount);
    }
    Ok((header, &buf[126..total]))
}

/// What [`SacnArbitrator::receive`] did with a packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RxOutcome {
    /// Stored as the latest data for its source.
    Accepted,
    /// Preview data discarded.
    PreviewIgnored,
    /// Sequence number was a duplicate or a late reordered packet.
    OutOfOrder,
    /// The source ended its stream and has been removed.
    Terminated,
    /// A start code other than `0x00` (for example per-address priority); not merged.
    OtherStartCode,
}

/// Result of [`SacnArbitrator::merge`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MergeInfo {
    /// Slots written to the output (the longest winning source).
    pub slots: u16,
    /// Winning priority.
    pub priority: u8,
    /// Sources that contributed (all at the winning priority).
    pub sources: u8,
}

#[derive(Clone, Copy)]
struct Source {
    active: bool,
    cid: [u8; 16],
    priority: u8,
    last_seq: u8,
    last_rx_ms: u32,
    slot_count: u16,
    data: [u8; 512],
}

impl Source {
    const EMPTY: Source = Source {
        active: false,
        cid: [0; 16],
        priority: 0,
        last_seq: 0,
        last_rx_ms: 0,
        slot_count: 0,
        data: [0; 512],
    };
}

/// Merges up to `MAX_SOURCES` sources of one universe.
///
/// The highest priority wins outright; sources tied on priority are merged per slot with
/// highest-takes-precedence. Sources are keyed by CID and retired on a terminate flag or after
/// [`SACN_SOURCE_TIMEOUT_MS`] of silence. Time is a caller-supplied wrapping millisecond counter.
///
/// The arbitrator holds `MAX_SOURCES` copies of a universe inline; keep it in a `static` or
/// allocation rather than on a small stack.
pub struct SacnArbitrator<const MAX_SOURCES: usize = 4> {
    sources: [Source; MAX_SOURCES],
    accept_preview: bool,
}

impl<const MAX_SOURCES: usize> SacnArbitrator<MAX_SOURCES> {
    /// An empty arbitrator that ignores preview data.
    pub const fn new() -> Self {
        Self {
            sources: [Source::EMPTY; MAX_SOURCES],
            accept_preview: false,
        }
    }

    /// Choose whether preview-flagged data is merged (default: ignored).
    pub fn set_accept_preview(&mut self, accept: bool) {
        self.accept_preview = accept;
    }

    /// Number of live sources.
    pub fn active_sources(&self) -> usize {
        self.sources.iter().filter(|s| s.active).count()
    }

    fn expired(now_ms: u32, last_ms: u32) -> bool {
        // Signed wrapped difference, so a `now` slightly behind `last` is not "ancient".
        (now_ms.wrapping_sub(last_ms) as i32) >= SACN_SOURCE_TIMEOUT_MS as i32
    }

    /// Retire sources silent for [`SACN_SOURCE_TIMEOUT_MS`]. Returns how many were removed.
    pub fn expire(&mut self, now_ms: u32) -> usize {
        let mut removed = 0;
        for s in self.sources.iter_mut() {
            if s.active && Self::expired(now_ms, s.last_rx_ms) {
                s.active = false;
                removed += 1;
            }
        }
        removed
    }

    /// Process a decoded packet.
    ///
    /// Returns [`DmxError::SourceTableFull`] when a new source arrives and every slot is held
    /// by a live source. `slots` must hold `header.slot_count` bytes.
    pub fn receive(&mut self, now_ms: u32, header: &SacnHeader, slots: &[u8]) -> Result<RxOutcome> {
        if slots.len() != header.slot_count as usize || slots.is_empty() || slots.len() > 512 {
            return Err(DmxError::InvalidSlotCount);
        }
        if header.priority > SACN_MAX_PRIORITY {
            return Err(DmxError::InvalidPriority);
        }
        self.expire(now_ms);
        let existing = self
            .sources
            .iter()
            .position(|s| s.active && s.cid == header.cid);

        if header.stream_terminated() {
            if let Some(i) = existing {
                self.sources[i].active = false;
            }
            return Ok(RxOutcome::Terminated);
        }
        if header.start_code != 0 {
            return Ok(RxOutcome::OtherStartCode);
        }
        if header.preview() && !self.accept_preview {
            return Ok(RxOutcome::PreviewIgnored);
        }

        let idx = match existing {
            Some(i) => {
                let diff = header.sequence.wrapping_sub(self.sources[i].last_seq) as i8;
                if (-19..=0).contains(&diff) {
                    return Ok(RxOutcome::OutOfOrder);
                }
                i
            }
            None => self
                .sources
                .iter()
                .position(|s| !s.active)
                .ok_or(DmxError::SourceTableFull)?,
        };
        let s = &mut self.sources[idx];
        s.active = true;
        s.cid = header.cid;
        s.priority = header.priority;
        s.last_seq = header.sequence;
        s.last_rx_ms = now_ms;
        s.slot_count = header.slot_count;
        s.data[..slots.len()].copy_from_slice(slots);
        Ok(RxOutcome::Accepted)
    }

    /// Merge live sources into `out`. Slots beyond the longest winning source are zeroed.
    /// Returns `None` when no source is live.
    pub fn merge(&mut self, now_ms: u32, out: &mut [u8; 512]) -> Option<MergeInfo> {
        self.expire(now_ms);
        let priority = self
            .sources
            .iter()
            .filter(|s| s.active)
            .map(|s| s.priority)
            .max()?;
        *out = [0; 512];
        let mut slots = 0u16;
        let mut sources = 0u8;
        for s in self
            .sources
            .iter()
            .filter(|s| s.active && s.priority == priority)
        {
            let n = s.slot_count as usize;
            for (o, &v) in out[..n].iter_mut().zip(s.data[..n].iter()) {
                if v > *o {
                    *o = v;
                }
            }
            slots = slots.max(s.slot_count);
            sources = sources.saturating_add(1);
        }
        Some(MergeInfo {
            slots,
            priority,
            sources,
        })
    }
}

impl<const MAX_SOURCES: usize> Default for SacnArbitrator<MAX_SOURCES> {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::boxed::Box;

    fn hdr(cid: u8, universe: u16, seq: u8, prio: u8, n: u16) -> SacnHeader {
        let mut h = SacnHeader::new([cid; 16], "unit test", universe, n);
        h.sequence = seq;
        h.priority = prio;
        h
    }

    #[test]
    fn multicast_addresses() {
        assert_eq!(sacn_ipv4_multicast(1), Ok([239, 255, 0, 1]));
        assert_eq!(sacn_ipv4_multicast(63999), Ok([239, 255, 0xF9, 0xFF]));
        assert_eq!(sacn_ipv4_multicast(64214), Ok([239, 255, 0xFA, 0xD6]));
        assert_eq!(sacn_ipv4_multicast(0), Err(DmxError::InvalidUniverse));
        assert_eq!(sacn_ipv4_multicast(64000), Err(DmxError::InvalidUniverse));
        let v6 = sacn_ipv6_multicast(0x0102).unwrap();
        assert_eq!(&v6[..2], &[0xFF, 0x18]);
        assert_eq!(v6[9], 0x83);
        assert_eq!(&v6[14..], &[0x01, 0x02]);
        assert_eq!(sacn_ipv6_multicast(0), Err(DmxError::InvalidUniverse));
        assert_eq!(sacn_ipv6_multicast(65535), Err(DmxError::InvalidUniverse));
    }

    #[test]
    fn encode_layout_and_round_trip() {
        let mut h = hdr(7, 0x1234, 200, 150, 512);
        h.options = OPT_PREVIEW;
        h.sync_address = 0xABCD;
        let slots: [u8; 512] = core::array::from_fn(|i| (i * 3) as u8);
        let mut buf = [0u8; SACN_MAX_PACKET_LEN];
        let n = encode_data_packet(&h, &slots, &mut buf).unwrap();
        assert_eq!(n, 638);
        assert_eq!(&buf[0..4], &[0, 0x10, 0, 0]);
        assert_eq!(&buf[4..16], b"ASC-E1.17\0\0\0");
        assert_eq!(&buf[16..18], &[0x72, 0x6E]); // 0x7000 | 622
        assert_eq!(&buf[18..22], &[0, 0, 0, 4]);
        assert_eq!(&buf[38..40], &[0x72, 0x58]); // 0x7000 | 600
        assert_eq!(&buf[40..44], &[0, 0, 0, 2]);
        assert_eq!(buf[108], 150);
        assert_eq!(&buf[113..115], &[0x12, 0x34]);
        assert_eq!(&buf[115..117], &[0x72, 0x0B]); // 0x7000 | 523
        assert_eq!(&buf[123..125], &[0x02, 0x01]);
        let (d, s) = decode_data_packet(&buf[..n]).unwrap();
        assert_eq!(d, h);
        assert_eq!(s, &slots[..]);
        assert_eq!(d.source_name_str(), Some("unit test"));
        assert!(d.preview());
    }

    #[test]
    fn rejects_bad_fields() {
        let h = hdr(1, 1, 0, 100, 4);
        let mut good = [0u8; 200];
        let n = encode_data_packet(&h, &[1, 2, 3, 4], &mut good).unwrap();
        assert!(decode_data_packet(&good[..n]).is_ok());

        let mutate = |at: usize, v: u8| {
            let mut b = good;
            b[at] = v;
            decode_data_packet(&b[..n]).map(|_| ())
        };
        assert_eq!(mutate(1, 0x11), Err(DmxError::BadMagic));
        assert_eq!(mutate(4, b'X'), Err(DmxError::BadMagic));
        assert_eq!(mutate(21, 8), Err(DmxError::BadVector));
        assert_eq!(mutate(43, 1), Err(DmxError::BadVector));
        assert_eq!(mutate(117, 3), Err(DmxError::BadVector));
        assert_eq!(mutate(118, 0xA2), Err(DmxError::BadVector));
        assert_eq!(mutate(121, 1), Err(DmxError::BadVector));
        assert_eq!(mutate(17, 0), Err(DmxError::BadLength));
        assert_eq!(mutate(39, 0), Err(DmxError::BadLength));
        assert_eq!(mutate(116, 0), Err(DmxError::BadLength));
        assert_eq!(mutate(108, 201), Err(DmxError::InvalidPriority));
        assert_eq!(mutate(114, 0), Err(DmxError::InvalidUniverse)); // universe 0
        assert_eq!(mutate(124, 0), Err(DmxError::InvalidSlotCount)); // zero property count
        assert_eq!(mutate(123, 2), Err(DmxError::InvalidSlotCount)); // 513 + 0x100 > 513
        assert_eq!(decode_data_packet(&good[..n - 1]), Err(DmxError::Truncated));
        assert_eq!(decode_data_packet(&good[..100]), Err(DmxError::Truncated));
    }

    #[test]
    fn rejects_universe_64000_and_prop_count_514() {
        let mut b = [0u8; 700];
        let n = encode_data_packet(&hdr(1, 1, 0, 100, 512), &[0; 512], &mut b).unwrap();
        b[113..115].copy_from_slice(&64000u16.to_be_bytes());
        assert_eq!(decode_data_packet(&b[..n]), Err(DmxError::InvalidUniverse));
        b[113..115].copy_from_slice(&1u16.to_be_bytes());
        b[123..125].copy_from_slice(&514u16.to_be_bytes());
        assert_eq!(decode_data_packet(&b[..n]), Err(DmxError::InvalidSlotCount));
    }

    #[test]
    fn encode_rejects_invalid_headers() {
        let mut b = [0u8; 700];
        assert_eq!(
            encode_data_packet(&hdr(1, 0, 0, 100, 1), &[0], &mut b),
            Err(DmxError::InvalidUniverse)
        );
        assert_eq!(
            encode_data_packet(&hdr(1, 64000, 0, 100, 1), &[0], &mut b),
            Err(DmxError::InvalidUniverse)
        );
        assert_eq!(
            encode_data_packet(&hdr(1, 1, 0, 201, 1), &[0], &mut b),
            Err(DmxError::InvalidPriority)
        );
        assert_eq!(
            encode_data_packet(&hdr(1, 1, 0, 200, 1), &[0, 1], &mut b),
            Err(DmxError::InvalidSlotCount)
        );
        assert_eq!(
            encode_data_packet(&hdr(1, 1, 0, 100, 513), &[0; 513], &mut b),
            Err(DmxError::InvalidSlotCount)
        );
        assert_eq!(
            encode_data_packet(&hdr(1, 1, 0, 100, 4), &[0; 4], &mut b[..129]),
            Err(DmxError::BufferTooSmall)
        );
    }

    #[test]
    fn source_name_truncates_on_char_boundary() {
        let name = "é".repeat(40); // 80 bytes
        let h = SacnHeader::new([0; 16], &name, 1, 1);
        assert_eq!(h.source_name[63], 0);
        assert!(h.source_name_str().is_some());
        assert_eq!(h.source_name_str().unwrap().len(), 62);
    }

    #[test]
    fn sequence_wrap_and_reordering() {
        let mut a: Box<SacnArbitrator<4>> = Box::default();
        let d = [10u8; 4];
        assert_eq!(
            a.receive(0, &hdr(1, 1, 254, 100, 4), &d),
            Ok(RxOutcome::Accepted)
        );
        assert_eq!(
            a.receive(1, &hdr(1, 1, 255, 100, 4), &d),
            Ok(RxOutcome::Accepted)
        );
        // 255 -> 0 wraps and is newer.
        assert_eq!(
            a.receive(2, &hdr(1, 1, 0, 100, 4), &d),
            Ok(RxOutcome::Accepted)
        );
        // Duplicate and slightly older packets are dropped.
        assert_eq!(
            a.receive(3, &hdr(1, 1, 0, 100, 4), &d),
            Ok(RxOutcome::OutOfOrder)
        );
        assert_eq!(
            a.receive(3, &hdr(1, 1, 250, 100, 4), &d),
            Ok(RxOutcome::OutOfOrder)
        );
        // A big jump (more than 19 behind, i.e. ahead modulo 256) is accepted.
        assert_eq!(
            a.receive(4, &hdr(1, 1, 100, 100, 4), &d),
            Ok(RxOutcome::Accepted)
        );
        // Boundary: exactly 19 behind is dropped, 20 behind is accepted.
        assert_eq!(
            a.receive(5, &hdr(1, 1, 81, 100, 4), &d),
            Ok(RxOutcome::OutOfOrder)
        );
        assert_eq!(
            a.receive(5, &hdr(1, 1, 80, 100, 4), &d),
            Ok(RxOutcome::Accepted)
        );
    }

    #[test]
    fn terminate_and_timeout_retire_sources() {
        let mut a: Box<SacnArbitrator<4>> = Box::default();
        let mut out = [0u8; 512];
        a.receive(1000, &hdr(1, 1, 0, 100, 2), &[5, 6]).unwrap();
        a.receive(1000, &hdr(2, 1, 0, 50, 2), &[9, 9]).unwrap();
        assert_eq!(a.merge(1000, &mut out).unwrap().priority, 100);
        let mut t = hdr(1, 1, 1, 100, 2);
        t.options = OPT_STREAM_TERMINATED;
        assert_eq!(a.receive(1001, &t, &[0, 0]), Ok(RxOutcome::Terminated));
        let m = a.merge(1002, &mut out).unwrap();
        assert_eq!((m.priority, m.sources, out[0]), (50, 1, 9));
        // 2499 ms is still alive, 2500 ms is retired.
        assert!(a.merge(1000 + 2499, &mut out).is_some());
        assert!(a.merge(1000 + 2500, &mut out).is_none());
        assert_eq!(a.active_sources(), 0);
    }

    #[test]
    fn timeout_survives_counter_wrap() {
        let mut a: Box<SacnArbitrator<2>> = Box::default();
        let mut out = [0u8; 512];
        let start = u32::MAX - 100;
        a.receive(start, &hdr(1, 1, 0, 100, 1), &[1]).unwrap();
        assert!(a.merge(start.wrapping_add(2000), &mut out).is_some());
        assert!(a.merge(start.wrapping_add(2500), &mut out).is_none());
    }

    #[test]
    fn highest_priority_wins_and_ties_merge_htp() {
        let mut a: Box<SacnArbitrator<4>> = Box::default();
        let mut out = [0u8; 512];
        a.receive(0, &hdr(1, 1, 0, 100, 4), &[10, 200, 30, 40])
            .unwrap();
        a.receive(0, &hdr(2, 1, 0, 100, 3), &[50, 20, 60]).unwrap();
        a.receive(0, &hdr(3, 1, 0, 90, 4), &[255, 255, 255, 255])
            .unwrap();
        let m = a.merge(0, &mut out).unwrap();
        assert_eq!(
            m,
            MergeInfo {
                slots: 4,
                priority: 100,
                sources: 2
            }
        );
        assert_eq!(&out[..5], &[50, 200, 60, 40, 0]);
        // A higher priority source takes over entirely.
        a.receive(1, &hdr(4, 1, 0, 150, 2), &[1, 2]).unwrap();
        let m = a.merge(1, &mut out).unwrap();
        assert_eq!(
            m,
            MergeInfo {
                slots: 2,
                priority: 150,
                sources: 1
            }
        );
        assert_eq!(&out[..3], &[1, 2, 0]);
    }

    #[test]
    fn preview_start_code_and_table_limits() {
        let mut a: Box<SacnArbitrator<2>> = Box::default();
        let mut p = hdr(1, 1, 0, 100, 1);
        p.options = OPT_PREVIEW;
        assert_eq!(a.receive(0, &p, &[1]), Ok(RxOutcome::PreviewIgnored));
        a.set_accept_preview(true);
        assert_eq!(a.receive(0, &p, &[1]), Ok(RxOutcome::Accepted));
        let mut alt = hdr(2, 1, 0, 100, 1);
        alt.start_code = 0xDD;
        assert_eq!(a.receive(0, &alt, &[1]), Ok(RxOutcome::OtherStartCode));
        assert_eq!(a.active_sources(), 1);
        a.receive(0, &hdr(3, 1, 0, 100, 1), &[1]).unwrap();
        assert_eq!(
            a.receive(0, &hdr(4, 1, 0, 100, 1), &[1]),
            Err(DmxError::SourceTableFull)
        );
        // A stale source frees its slot.
        assert_eq!(
            a.receive(3000, &hdr(4, 1, 0, 100, 1), &[1]),
            Ok(RxOutcome::Accepted)
        );
        assert_eq!(
            a.receive(3000, &hdr(4, 1, 1, 100, 2), &[1]),
            Err(DmxError::InvalidSlotCount)
        );
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn encode_vec_matches() {
        let h = hdr(1, 1, 0, 100, 2);
        let v = encode_data_packet_vec(&h, &[1, 2]).unwrap();
        assert_eq!(v.len(), 128);
        assert_eq!(decode_data_packet(&v).unwrap().0, h);
    }
}
