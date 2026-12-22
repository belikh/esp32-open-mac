//! AX.25 v2.0 unnumbered-information framing.
//!
//! Two codecs are provided: the raw byte form carried inside KISS (no FCS,
//! no flags) and the on-air HDLC bit-stuffed form with FCS. Bit streams are
//! packed least significant bit first, matching AX.25 transmission order, so
//! a flag appears as the byte `0x7E` when byte aligned. NRZI and modulation
//! belong to the modem layer.

use crate::AprsError;

/// Maximum number of digipeaters.
pub const MAX_DIGIS: usize = 8;
/// Maximum information-field length.
pub const MAX_INFO: usize = 256;
/// UI control byte (P/F bit clear).
pub const CONTROL_UI: u8 = 0x03;
/// "No layer 3" protocol identifier.
pub const PID_NO_L3: u8 = 0xF0;
/// Longest raw frame: 10 addresses, control, PID, info.
pub const MAX_RAW_FRAME: usize = (2 + MAX_DIGIS) * 7 + 2 + MAX_INFO;

/// One AX.25 address.
///
/// `h_bit` is the has-been-repeated bit of a digipeater and the
/// command/response bit of the destination and source.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Callsign {
    pub call: [u8; 6],
    pub ssid: u8,
    pub h_bit: bool,
}

impl Callsign {
    /// An all-space placeholder address.
    pub const EMPTY: Self = Self { call: [b' '; 6], ssid: 0, h_bit: false };

    /// Build from 1 to 6 alphanumeric characters (lower case is upper-cased).
    pub fn new(call: &[u8], ssid: u8) -> Result<Self, AprsError> {
        if call.is_empty() || call.len() > 6 {
            return Err(AprsError::InvalidCallsign);
        }
        if ssid > 15 {
            return Err(AprsError::InvalidSsid);
        }
        let mut c = [b' '; 6];
        for (d, &s) in c.iter_mut().zip(call) {
            if !s.is_ascii_alphanumeric() {
                return Err(AprsError::InvalidCallsign);
            }
            *d = s.to_ascii_uppercase();
        }
        Ok(Self { call: c, ssid, h_bit: false })
    }

    /// Parse `CALL`, `CALL-N`, optionally followed by `*` (sets `h_bit`).
    pub fn parse(text: &[u8]) -> Result<Self, AprsError> {
        let (text, h) = match text.split_last() {
            Some((&b'*', rest)) => (rest, true),
            _ => (text, false),
        };
        let (call, ssid) = match text.iter().position(|&c| c == b'-') {
            Some(p) => {
                let s = &text[p + 1..];
                if s.is_empty() || s.len() > 2 || !s.iter().all(u8::is_ascii_digit) {
                    return Err(AprsError::InvalidSsid);
                }
                let v = s.iter().fold(0u8, |a, &d| a * 10 + (d - b'0'));
                (&text[..p], v)
            }
            None => (text, 0),
        };
        let mut c = Self::new(call, ssid)?;
        c.h_bit = h;
        Ok(c)
    }

    /// Same station: callsign and SSID equal, ignoring the `h_bit`.
    pub fn same_station(&self, other: &Self) -> bool {
        self.call == other.call && self.ssid == other.ssid
    }

    /// Callsign characters without trailing padding.
    pub fn call_bytes(&self) -> &[u8] {
        let n = self.call.iter().rposition(|&c| c != b' ').map_or(0, |p| p + 1);
        &self.call[..n]
    }

    /// Write `CALL[-SSID][*]`; `star` appends `*` when `h_bit` is set.
    /// Returns the number of bytes written.
    pub fn write_text(&self, out: &mut [u8], star: bool) -> Result<usize, AprsError> {
        let call = self.call_bytes();
        let mut n = 0;
        let mut put = |b: u8, out: &mut [u8]| -> Result<(), AprsError> {
            *out.get_mut(n).ok_or(AprsError::BufferTooSmall)? = b;
            n += 1;
            Ok(())
        };
        for &c in call {
            put(c, out)?;
        }
        if self.ssid > 0 {
            put(b'-', out)?;
            if self.ssid >= 10 {
                put(b'1', out)?;
            }
            put(b'0' + self.ssid % 10, out)?;
        }
        if star && self.h_bit {
            put(b'*', out)?;
        }
        Ok(n)
    }

    fn to_wire(self, ea: bool) -> [u8; 7] {
        let mut w = [0u8; 7];
        for (d, &s) in w.iter_mut().zip(&self.call) {
            *d = s << 1;
        }
        w[6] = 0x60 | (u8::from(self.h_bit) << 7) | (self.ssid << 1) | u8::from(ea);
        w
    }

    fn from_wire(w: &[u8]) -> Result<Self, AprsError> {
        let mut call = [b' '; 6];
        let mut seen_space = false;
        for (d, &b) in call.iter_mut().zip(w) {
            if b & 1 != 0 {
                return Err(AprsError::BadAddress);
            }
            let c = b >> 1;
            if c == b' ' {
                seen_space = true;
            } else if seen_space || !c.is_ascii_alphanumeric() || c.is_ascii_lowercase() {
                return Err(AprsError::InvalidCallsign);
            }
            *d = c;
        }
        if call[0] == b' ' {
            return Err(AprsError::InvalidCallsign);
        }
        Ok(Self { call, ssid: (w[6] >> 1) & 0xF, h_bit: w[6] & 0x80 != 0 })
    }
}

/// A UI frame; the information field is borrowed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ax25Frame<'a> {
    pub dest: Callsign,
    pub src: Callsign,
    pub digis: [Callsign; MAX_DIGIS],
    pub digi_count: u8,
    pub control: u8,
    pub pid: u8,
    pub info: &'a [u8],
}

impl<'a> Ax25Frame<'a> {
    /// A UI frame with the destination command bit set (AX.25 v2.0 command).
    pub fn ui(
        src: Callsign,
        dest: Callsign,
        digis: &[Callsign],
        info: &'a [u8],
    ) -> Result<Self, AprsError> {
        if digis.len() > MAX_DIGIS {
            return Err(AprsError::TooManyDigis);
        }
        if info.len() > MAX_INFO {
            return Err(AprsError::InfoTooLong);
        }
        let mut d = [Callsign::EMPTY; MAX_DIGIS];
        d[..digis.len()].copy_from_slice(digis);
        let mut dest = dest;
        dest.h_bit = true;
        let mut src = src;
        src.h_bit = false;
        Ok(Self {
            dest,
            src,
            digis: d,
            digi_count: digis.len() as u8,
            control: CONTROL_UI,
            pid: PID_NO_L3,
            info,
        })
    }

    /// The digipeater path in use.
    pub fn path(&self) -> &[Callsign] {
        &self.digis[..self.digi_count as usize]
    }
}

/// Encode to the raw byte form used inside KISS (no flags, no FCS).
pub fn encode_ax25_raw(frame: &Ax25Frame<'_>, out: &mut [u8]) -> Result<usize, AprsError> {
    let nd = frame.digi_count as usize;
    if nd > MAX_DIGIS {
        return Err(AprsError::TooManyDigis);
    }
    if frame.info.len() > MAX_INFO {
        return Err(AprsError::InfoTooLong);
    }
    let total = (2 + nd) * 7 + 2 + frame.info.len();
    if out.len() < total {
        return Err(AprsError::BufferTooSmall);
    }
    out[..7].copy_from_slice(&frame.dest.to_wire(false));
    out[7..14].copy_from_slice(&frame.src.to_wire(nd == 0));
    for (i, d) in frame.path().iter().enumerate() {
        out[14 + i * 7..21 + i * 7].copy_from_slice(&d.to_wire(i + 1 == nd));
    }
    let p = (2 + nd) * 7;
    out[p] = frame.control;
    out[p + 1] = frame.pid;
    out[p + 2..total].copy_from_slice(frame.info);
    Ok(total)
}

/// Decode a raw AX.25 UI frame (no flags, no FCS).
pub fn decode_ax25_raw(raw: &[u8]) -> Result<Ax25Frame<'_>, AprsError> {
    // Walk 7-byte address fields until the extension bit terminates them.
    let mut n_addr = 0;
    loop {
        let end = (n_addr + 1) * 7;
        if raw.len() < end {
            return Err(if n_addr == 0 && raw.len() < 7 {
                AprsError::FrameTooShort
            } else {
                AprsError::BadAddress
            });
        }
        n_addr += 1;
        if raw[end - 1] & 1 != 0 {
            break;
        }
        if n_addr == 2 + MAX_DIGIS {
            return Err(AprsError::BadAddress);
        }
    }
    if n_addr < 2 {
        return Err(AprsError::BadAddress);
    }
    let hdr = n_addr * 7;
    if raw.len() < hdr + 2 {
        return Err(AprsError::FrameTooShort);
    }
    let control = raw[hdr];
    if control & 0xEF != CONTROL_UI || raw[hdr + 1] != PID_NO_L3 {
        return Err(AprsError::NotUi);
    }
    let info = &raw[hdr + 2..];
    if info.len() > MAX_INFO {
        return Err(AprsError::InfoTooLong);
    }
    let mut digis = [Callsign::EMPTY; MAX_DIGIS];
    for (i, d) in digis.iter_mut().enumerate().take(n_addr - 2) {
        *d = Callsign::from_wire(&raw[14 + i * 7..21 + i * 7])?;
    }
    Ok(Ax25Frame {
        dest: Callsign::from_wire(&raw[..7])?,
        src: Callsign::from_wire(&raw[7..14])?,
        digis,
        digi_count: (n_addr - 2) as u8,
        control,
        pid: raw[hdr + 1],
        info,
    })
}

/// CRC-16/X-25 (reflected polynomial `0x8408`, init `0xFFFF`, xor-out
/// `0xFFFF`) as used for the AX.25 frame check sequence.
pub fn crc16_x25(data: &[u8]) -> u16 {
    let mut crc = 0xFFFFu16;
    for &b in data {
        crc ^= u16::from(b);
        for _ in 0..8 {
            crc = if crc & 1 != 0 { (crc >> 1) ^ 0x8408 } else { crc >> 1 };
        }
    }
    !crc
}

struct BitOut<'a> {
    out: &'a mut [u8],
    n: usize,
    ones: u8,
}

impl BitOut<'_> {
    fn raw(&mut self, bit: bool) -> Result<(), AprsError> {
        let byte = self.out.get_mut(self.n / 8).ok_or(AprsError::BufferTooSmall)?;
        if bit {
            *byte |= 1 << (self.n % 8);
        }
        self.n += 1;
        Ok(())
    }

    fn flag(&mut self) -> Result<(), AprsError> {
        for i in 0..8 {
            self.raw(0x7E >> i & 1 != 0)?;
        }
        self.ones = 0;
        Ok(())
    }

    fn data_byte(&mut self, b: u8) -> Result<(), AprsError> {
        for i in 0..8 {
            let bit = b >> i & 1 != 0;
            self.raw(bit)?;
            if bit {
                self.ones += 1;
                if self.ones == 5 {
                    self.raw(false)?;
                    self.ones = 0;
                }
            } else {
                self.ones = 0;
            }
        }
        Ok(())
    }
}

/// Encode `raw` (frame without FCS) as an HDLC bit stream: `flags` opening
/// flags (at least one), bit-stuffed data with FCS, one closing flag.
/// Returns the number of bits written; `out` is cleared first.
pub fn encode_hdlc_bits(raw: &[u8], flags: usize, out: &mut [u8]) -> Result<usize, AprsError> {
    if flags == 0 {
        return Err(AprsError::Malformed);
    }
    out.fill(0);
    let mut w = BitOut { out, n: 0, ones: 0 };
    for _ in 0..flags {
        w.flag()?;
    }
    for &b in raw {
        w.data_byte(b)?;
    }
    let fcs = crc16_x25(raw).to_le_bytes();
    w.data_byte(fcs[0])?;
    w.data_byte(fcs[1])?;
    w.flag()?;
    Ok(w.n)
}

/// Streaming HDLC deframer with `MAX` bytes of frame storage.
#[derive(Debug, Clone)]
pub struct HdlcDeframer<const MAX: usize = 340> {
    sr: u8,
    ones: u8,
    in_frame: bool,
    nbits: usize,
    buf: [u8; MAX],
}

impl<const MAX: usize> Default for HdlcDeframer<MAX> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const MAX: usize> HdlcDeframer<MAX> {
    /// A deframer hunting for its first flag.
    pub const fn new() -> Self {
        Self { sr: 0, ones: 0, in_frame: false, nbits: 0, buf: [0; MAX] }
    }

    /// Feed one received bit. Returns a frame (FCS verified and removed) or
    /// an error when a frame ends or is aborted.
    pub fn push_bit(&mut self, bit: bool) -> Option<Result<&[u8], AprsError>> {
        self.sr = (self.sr >> 1) | (u8::from(bit) << 7);
        if self.sr == 0x7E {
            let was = self.in_frame;
            let nbits = self.nbits.saturating_sub(7);
            self.in_frame = true;
            self.nbits = 0;
            self.ones = 0;
            if !was || nbits == 0 {
                return None;
            }
            if !nbits.is_multiple_of(8) {
                return Some(Err(AprsError::BadBitCount));
            }
            let len = nbits / 8;
            if len < 2 + 14 + 1 {
                return Some(Err(AprsError::FrameTooShort));
            }
            let (body, fcs) = self.buf[..len].split_at(len - 2);
            if crc16_x25(body).to_le_bytes() != [fcs[0], fcs[1]] {
                return Some(Err(AprsError::BadFcs));
            }
            return Some(Ok(&self.buf[..len - 2]));
        }
        if bit {
            self.ones = self.ones.saturating_add(1);
            if self.ones >= 7 {
                let was = self.in_frame;
                self.in_frame = false;
                self.nbits = 0;
                return if was { Some(Err(AprsError::HdlcAbort)) } else { None };
            }
        } else {
            let stuffed = self.ones == 5;
            self.ones = 0;
            if stuffed {
                return None;
            }
        }
        if self.in_frame {
            let idx = self.nbits / 8;
            if idx >= MAX {
                self.in_frame = false;
                self.nbits = 0;
                return Some(Err(AprsError::FrameTooLong));
            }
            if self.nbits.is_multiple_of(8) {
                self.buf[idx] = 0;
            }
            if bit {
                self.buf[idx] |= 1 << (self.nbits % 8);
            }
            self.nbits += 1;
        }
        None
    }
}

/// Decode the first complete frame from a packed bit stream (see module
/// docs for bit order). Copies the frame (without FCS) into `out`.
pub fn decode_hdlc_bits(bits: &[u8], nbits: usize, out: &mut [u8]) -> Result<usize, AprsError> {
    if nbits > bits.len() * 8 {
        return Err(AprsError::Malformed);
    }
    let mut d = HdlcDeframer::<340>::new();
    for i in 0..nbits {
        if let Some(r) = d.push_bit(bits[i / 8] >> (i % 8) & 1 != 0) {
            let frame = r?;
            let dst = out.get_mut(..frame.len()).ok_or(AprsError::BufferTooSmall)?;
            dst.copy_from_slice(frame);
            return Ok(frame.len());
        }
    }
    Err(AprsError::NoFrame)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    fn sample<'a>(info: &'a [u8], digis: &[&[u8]]) -> Ax25Frame<'a> {
        let d: Vec<Callsign> = digis.iter().map(|c| Callsign::parse(c).unwrap()).collect();
        Ax25Frame::ui(
            Callsign::parse(b"VK4ABC-9").unwrap(),
            Callsign::parse(b"APRS").unwrap(),
            &d,
            info,
        )
        .unwrap()
    }

    #[test]
    fn crc_check_value() {
        assert_eq!(crc16_x25(b"123456789"), 0x906E);
        assert_eq!(crc16_x25(b""), 0x0000);
    }

    #[test]
    fn raw_round_trip_with_path() {
        let f = sample(b"!4903.50N/07201.75W-Test", &[b"WIDE1-1", b"WIDE2-2"]);
        let mut buf = [0u8; MAX_RAW_FRAME];
        let n = encode_ax25_raw(&f, &mut buf).unwrap();
        assert_eq!(n, 4 * 7 + 2 + 24);
        // EA set only on the last address.
        assert_eq!(buf[6] & 1, 0);
        assert_eq!(buf[13] & 1, 0);
        assert_eq!(buf[20] & 1, 0);
        assert_eq!(buf[27] & 1, 1);
        let g = decode_ax25_raw(&buf[..n]).unwrap();
        assert_eq!(f, g);
    }

    #[test]
    fn ea_on_source_when_no_digis() {
        let f = sample(b"x", &[]);
        let mut buf = [0u8; 64];
        let n = encode_ax25_raw(&f, &mut buf).unwrap();
        assert_eq!(buf[13] & 1, 1);
        assert_eq!(decode_ax25_raw(&buf[..n]).unwrap(), f);
    }

    #[test]
    fn missing_ea_is_rejected_without_overrun() {
        let raw = [0x82u8; 90]; // never terminates
        assert_eq!(decode_ax25_raw(&raw), Err(AprsError::BadAddress));
        assert_eq!(decode_ax25_raw(&raw[..20]), Err(AprsError::BadAddress));
        assert_eq!(decode_ax25_raw(&raw[..3]), Err(AprsError::FrameTooShort));
        assert_eq!(decode_ax25_raw(&[]), Err(AprsError::FrameTooShort));
    }

    #[test]
    fn rejects_non_ui_and_long_info() {
        let f = sample(b"abc", &[]);
        let mut buf = [0u8; 300];
        let n = encode_ax25_raw(&f, &mut buf).unwrap();
        let mut bad = buf;
        bad[14] = 0x3F; // SABM
        assert_eq!(decode_ax25_raw(&bad[..n]), Err(AprsError::NotUi));
        bad = buf;
        bad[15] = 0xCF;
        assert_eq!(decode_ax25_raw(&bad[..n]), Err(AprsError::NotUi));
        let big = [b'a'; 257];
        assert_eq!(
            Ax25Frame::ui(f.src, f.dest, &[], &big),
            Err(AprsError::InfoTooLong)
        );
        let mut long = [0u8; 400];
        long[..n - 3].copy_from_slice(&buf[..n - 3]);
        assert_eq!(decode_ax25_raw(&long[..16 + 257]), Err(AprsError::InfoTooLong));
    }

    #[test]
    fn callsign_parse_and_text() {
        let c = Callsign::parse(b"wide2-2*").unwrap();
        assert_eq!(c.call_bytes(), b"WIDE2");
        assert_eq!((c.ssid, c.h_bit), (2, true));
        let mut out = [0u8; 12];
        let n = c.write_text(&mut out, true).unwrap();
        assert_eq!(&out[..n], b"WIDE2-2*");
        let c = Callsign::parse(b"N0CALL-15").unwrap();
        let n = c.write_text(&mut out, true).unwrap();
        assert_eq!(&out[..n], b"N0CALL-15");
        assert_eq!(Callsign::parse(b"N0CALL-16"), Err(AprsError::InvalidSsid));
        assert_eq!(Callsign::parse(b"TOOLONGCALL"), Err(AprsError::InvalidCallsign));
        assert_eq!(Callsign::parse(b"AB-"), Err(AprsError::InvalidSsid));
        assert_eq!(Callsign::parse(b""), Err(AprsError::InvalidCallsign));
        assert_eq!(c.write_text(&mut out[..3], false), Err(AprsError::BufferTooSmall));
    }

    #[test]
    fn hdlc_round_trip_and_stuffing() {
        // Info of 0xFF bytes forces lots of stuffing.
        let info = [0xFFu8; 40];
        let f = sample(&info, &[b"WIDE1-1"]);
        let mut raw = [0u8; MAX_RAW_FRAME];
        let n = encode_ax25_raw(&f, &mut raw).unwrap();
        let mut bits = [0u8; 512];
        let nb = encode_hdlc_bits(&raw[..n], 4, &mut bits).unwrap();
        assert_eq!(bits[0], 0x7E);
        // No run of six ones between the flags.
        let start = 4 * 8;
        let mut run = 0;
        for i in start..nb - 8 {
            if bits[i / 8] >> (i % 8) & 1 != 0 {
                run += 1;
                assert!(run <= 5);
            } else {
                run = 0;
            }
        }
        let mut out = [0u8; 400];
        let m = decode_hdlc_bits(&bits, nb, &mut out).unwrap();
        assert_eq!(&out[..m], &raw[..n]);
    }

    #[test]
    fn hdlc_detects_corruption_abort_and_truncation() {
        let f = sample(b"hello", &[]);
        let mut raw = [0u8; 100];
        let n = encode_ax25_raw(&f, &mut raw).unwrap();
        let mut bits = [0u8; 128];
        let nb = encode_hdlc_bits(&raw[..n], 1, &mut bits).unwrap();
        let mut out = [0u8; 100];
        // Bit flip in the payload.
        let mut bad = bits;
        bad[10] ^= 0x04;
        assert_eq!(decode_hdlc_bits(&bad, nb, &mut out), Err(AprsError::BadFcs));
        // Seven ones inside the frame abort it.
        let mut ab = [0u8; 16];
        ab[0] = 0x7E;
        ab[1] = 0xFF;
        ab[2] = 0xFF;
        assert_eq!(decode_hdlc_bits(&ab, 24, &mut out), Err(AprsError::HdlcAbort));
        // Missing closing flag.
        assert_eq!(decode_hdlc_bits(&bits, nb - 8, &mut out), Err(AprsError::NoFrame));
        assert_eq!(decode_hdlc_bits(&bits, 5000, &mut out), Err(AprsError::Malformed));
        let mut tiny = [0u8; 4];
        assert_eq!(encode_hdlc_bits(&raw[..n], 1, &mut tiny), Err(AprsError::BufferTooSmall));
        assert_eq!(encode_hdlc_bits(&raw[..n], 0, &mut bits), Err(AprsError::Malformed));
        let mut small_out = [0u8; 4];
        assert_eq!(decode_hdlc_bits(&bits, nb, &mut small_out), Err(AprsError::BufferTooSmall));
    }

    #[test]
    fn hdlc_streaming_resyncs_after_abort() {
        let f = sample(b"two", &[]);
        let mut raw = [0u8; 100];
        let n = encode_ax25_raw(&f, &mut raw).unwrap();
        let mut bits = [0u8; 128];
        let nb = encode_hdlc_bits(&raw[..n], 2, &mut bits).unwrap();
        let mut d = HdlcDeframer::<340>::new();
        // 20 bits of noise containing an abort, then a good frame.
        let mut results = Vec::new();
        for _ in 0..3 {
            d.push_bit(false);
        }
        for _ in 0..20 {
            if let Some(r) = d.push_bit(true) {
                results.push(r.map(|f| f.len()));
            }
        }
        for i in 0..nb {
            if let Some(r) = d.push_bit(bits[i / 8] >> (i % 8) & 1 != 0) {
                results.push(r.map(|f| f.len()));
            }
        }
        assert_eq!(results, std::vec![Ok(n)]);
    }

    #[test]
    fn deframer_overflow_reported() {
        let mut d = HdlcDeframer::<8>::new();
        let mut got = None;
        for b in [0, 1, 1, 1, 1, 1, 1, 0] {
            d.push_bit(b == 1);
        }
        for i in 0..200 {
            if let Some(r) = d.push_bit(i % 3 == 0) {
                got = Some(r.map(|f| f.len()));
                break;
            }
        }
        assert_eq!(got, Some(Err(AprsError::FrameTooLong)));
    }
}
