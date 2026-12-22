//! Art-Net 4 over UDP port 6454: `ArtDmx`, `ArtPoll` and `ArtPollReply`.
//!
//! Art-Net mixes byte orders, which is the usual source of bugs:
//!
//! | Field | Byte order |
//! |---|---|
//! | OpCode | little endian |
//! | Protocol version | big endian |
//! | `ArtDmx` port-address (`SubUni`, `Net`) | little endian |
//! | `ArtDmx` length | big endian |
//! | `ArtPollReply` port, ESTA manufacturer | little endian |
//! | `ArtPollReply` version, OEM, port count, refresh rate | big endian |

use crate::{DmxError, Result};

/// UDP port used by Art-Net.
pub const ART_NET_PORT: u16 = 6454;
/// Packet identifier: `"Art-Net"` followed by a NUL.
pub const ART_NET_ID: [u8; 8] = *b"Art-Net\0";
/// Protocol version this crate emits and the minimum it accepts.
pub const ART_NET_PROTOCOL_VERSION: u16 = 14;

pub const OP_POLL: u16 = 0x2000;
pub const OP_POLL_REPLY: u16 = 0x2100;
pub const OP_DMX: u16 = 0x5000;

/// Bytes before the slot data in `ArtDmx`.
pub const ART_DMX_HEADER_LEN: usize = 18;
/// Length of an `ArtPoll` packet (version 14 layout).
pub const ART_POLL_LEN: usize = 14;
/// Length of an `ArtPollReply` packet.
pub const ART_POLL_REPLY_LEN: usize = 239;
/// Highest 15-bit port-address.
pub const MAX_PORT_ADDRESS: u16 = 0x7FFF;

/// Read the opcode of any Art-Net packet after checking the identifier.
pub fn opcode(buf: &[u8]) -> Result<u16> {
    if buf.len() < 10 {
        return Err(DmxError::Truncated);
    }
    if buf[..8] != ART_NET_ID {
        return Err(DmxError::BadMagic);
    }
    Ok(u16::from_le_bytes([buf[8], buf[9]]))
}

fn check_header(buf: &[u8], expected_op: u16, min_len: usize) -> Result<()> {
    let op = opcode(buf)?;
    if op != expected_op {
        return Err(DmxError::BadOpcode(op));
    }
    if buf.len() < min_len {
        return Err(DmxError::Truncated);
    }
    Ok(())
}

fn write_header(out: &mut [u8], op: u16) {
    out[..8].copy_from_slice(&ART_NET_ID);
    out[8..10].copy_from_slice(&op.to_le_bytes());
}

/// Combine a 7-bit net, 4-bit sub-net and 4-bit universe into a 15-bit port-address.
pub const fn port_address(net: u8, sub_net: u8, universe: u8) -> Result<u16> {
    if net > 0x7F || sub_net > 0x0F || universe > 0x0F {
        return Err(DmxError::InvalidPortAddress);
    }
    Ok(((net as u16) << 8) | ((sub_net as u16) << 4) | universe as u16)
}

/// Fixed fields of an `ArtDmx` packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ArtDmx {
    /// Sequence number, `0` meaning "sequencing disabled".
    pub sequence: u8,
    /// Physical input port the data came from (informational).
    pub physical: u8,
    /// 15-bit port-address: `Net << 8 | SubUni`.
    pub port_address: u16,
    /// Slot data length: even, `2..=512`.
    pub length: u16,
}

impl ArtDmx {
    fn validate(&self) -> Result<()> {
        if self.port_address > MAX_PORT_ADDRESS {
            return Err(DmxError::InvalidPortAddress);
        }
        if self.length < 2 || self.length > 512 || self.length & 1 != 0 {
            return Err(DmxError::InvalidSlotCount);
        }
        Ok(())
    }

    /// Encode with `data` as the slots; `data.len()` must equal `self.length`.
    pub fn encode(&self, data: &[u8], out: &mut [u8]) -> Result<usize> {
        self.validate()?;
        if data.len() != self.length as usize {
            return Err(DmxError::InvalidSlotCount);
        }
        let total = ART_DMX_HEADER_LEN + data.len();
        if out.len() < total {
            return Err(DmxError::BufferTooSmall);
        }
        write_header(out, OP_DMX);
        out[10..12].copy_from_slice(&ART_NET_PROTOCOL_VERSION.to_be_bytes());
        out[12] = self.sequence;
        out[13] = self.physical;
        out[14..16].copy_from_slice(&self.port_address.to_le_bytes());
        out[16..18].copy_from_slice(&self.length.to_be_bytes());
        out[18..total].copy_from_slice(data);
        Ok(total)
    }

    /// Decode, returning the header fields and the slot bytes.
    pub fn decode(buf: &[u8]) -> Result<(Self, &[u8])> {
        check_header(buf, OP_DMX, ART_DMX_HEADER_LEN)?;
        if u16::from_be_bytes([buf[10], buf[11]]) < ART_NET_PROTOCOL_VERSION {
            return Err(DmxError::BadVersion);
        }
        let dmx = Self {
            sequence: buf[12],
            physical: buf[13],
            port_address: u16::from_le_bytes([buf[14], buf[15]]),
            length: u16::from_be_bytes([buf[16], buf[17]]),
        };
        dmx.validate()?;
        let end = ART_DMX_HEADER_LEN + dmx.length as usize;
        if buf.len() < end {
            return Err(DmxError::Truncated);
        }
        Ok((dmx, &buf[ART_DMX_HEADER_LEN..end]))
    }

    /// Encode into a freshly allocated vector.
    #[cfg(feature = "alloc")]
    pub fn encode_vec(&self, data: &[u8]) -> Result<alloc::vec::Vec<u8>> {
        let mut v = alloc::vec![0u8; ART_DMX_HEADER_LEN + data.len()];
        let n = self.encode(data, &mut v)?;
        v.truncate(n);
        Ok(v)
    }
}

/// `ArtPoll` (node discovery request).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ArtPoll {
    /// `TalkToMe` flags: bit 1 send replies on change, bit 2 send diagnostics, bit 3 unicast
    /// diagnostics, bit 4 disable VLC.
    pub talk_to_me: u8,
    /// Lowest diagnostic priority the controller wants.
    pub diag_priority: u8,
}

impl ArtPoll {
    pub fn encode(&self, out: &mut [u8]) -> Result<usize> {
        if out.len() < ART_POLL_LEN {
            return Err(DmxError::BufferTooSmall);
        }
        write_header(out, OP_POLL);
        out[10..12].copy_from_slice(&ART_NET_PROTOCOL_VERSION.to_be_bytes());
        out[12] = self.talk_to_me;
        out[13] = self.diag_priority;
        Ok(ART_POLL_LEN)
    }

    /// Decode. Longer packets (later protocol revisions append target port bounds) are accepted;
    /// the extra bytes are ignored.
    pub fn decode(buf: &[u8]) -> Result<Self> {
        check_header(buf, OP_POLL, ART_POLL_LEN)?;
        if u16::from_be_bytes([buf[10], buf[11]]) < ART_NET_PROTOCOL_VERSION {
            return Err(DmxError::BadVersion);
        }
        Ok(Self {
            talk_to_me: buf[12],
            diag_priority: buf[13],
        })
    }
}

/// `ArtPollReply` (node description, 239 bytes). Fields not modelled individually are kept raw.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ArtPollReply {
    pub ip_address: [u8; 4],
    /// UDP port the node listens on (normally [`ART_NET_PORT`]).
    pub port: u16,
    pub firmware_version: u16,
    pub net_switch: u8,
    pub sub_switch: u8,
    pub oem: u16,
    pub ubea_version: u8,
    pub status1: u8,
    pub esta_manufacturer: u16,
    pub short_name: [u8; 18],
    pub long_name: [u8; 64],
    pub node_report: [u8; 64],
    pub num_ports: u16,
    pub port_types: [u8; 4],
    pub good_input: [u8; 4],
    pub good_output_a: [u8; 4],
    pub sw_in: [u8; 4],
    pub sw_out: [u8; 4],
    pub acn_priority: u8,
    pub sw_macro: u8,
    pub sw_remote: u8,
    pub style: u8,
    pub mac: [u8; 6],
    pub bind_ip: [u8; 4],
    pub bind_index: u8,
    pub status2: u8,
    pub good_output_b: [u8; 4],
    pub status3: u8,
    pub default_responder_uid: [u8; 6],
    pub user: u16,
    pub refresh_rate: u16,
    pub background_queue_policy: u8,
}

impl ArtPollReply {
    /// A reply with sensible defaults: port 6454, no ports, names truncated to fit and a NUL
    /// terminator kept.
    pub fn new(ip_address: [u8; 4], mac: [u8; 6], short_name: &str, long_name: &str) -> Self {
        fn fill<const N: usize>(dst: &mut [u8; N], s: &str) {
            let mut n = s.len().min(N - 1);
            while n > 0 && !s.is_char_boundary(n) {
                n -= 1;
            }
            dst[..n].copy_from_slice(&s.as_bytes()[..n]);
        }
        let mut r = Self {
            ip_address,
            port: ART_NET_PORT,
            firmware_version: 0,
            net_switch: 0,
            sub_switch: 0,
            oem: 0,
            ubea_version: 0,
            status1: 0,
            esta_manufacturer: 0,
            short_name: [0; 18],
            long_name: [0; 64],
            node_report: [0; 64],
            num_ports: 0,
            port_types: [0; 4],
            good_input: [0; 4],
            good_output_a: [0; 4],
            sw_in: [0; 4],
            sw_out: [0; 4],
            acn_priority: 100,
            sw_macro: 0,
            sw_remote: 0,
            style: 0,
            mac,
            bind_ip: ip_address,
            bind_index: 1,
            status2: 0,
            good_output_b: [0; 4],
            status3: 0,
            default_responder_uid: [0; 6],
            user: 0,
            refresh_rate: 0,
            background_queue_policy: 0,
        };
        fill(&mut r.short_name, short_name);
        fill(&mut r.long_name, long_name);
        r
    }

    pub fn encode(&self, out: &mut [u8]) -> Result<usize> {
        if out.len() < ART_POLL_REPLY_LEN {
            return Err(DmxError::BufferTooSmall);
        }
        let out = &mut out[..ART_POLL_REPLY_LEN];
        out.fill(0);
        write_header(out, OP_POLL_REPLY);
        out[10..14].copy_from_slice(&self.ip_address);
        out[14..16].copy_from_slice(&self.port.to_le_bytes());
        out[16..18].copy_from_slice(&self.firmware_version.to_be_bytes());
        out[18] = self.net_switch;
        out[19] = self.sub_switch;
        out[20..22].copy_from_slice(&self.oem.to_be_bytes());
        out[22] = self.ubea_version;
        out[23] = self.status1;
        out[24..26].copy_from_slice(&self.esta_manufacturer.to_le_bytes());
        out[26..44].copy_from_slice(&self.short_name);
        out[44..108].copy_from_slice(&self.long_name);
        out[108..172].copy_from_slice(&self.node_report);
        out[172..174].copy_from_slice(&self.num_ports.to_be_bytes());
        out[174..178].copy_from_slice(&self.port_types);
        out[178..182].copy_from_slice(&self.good_input);
        out[182..186].copy_from_slice(&self.good_output_a);
        out[186..190].copy_from_slice(&self.sw_in);
        out[190..194].copy_from_slice(&self.sw_out);
        out[194] = self.acn_priority;
        out[195] = self.sw_macro;
        out[196] = self.sw_remote;
        // 197..200 spare
        out[200] = self.style;
        out[201..207].copy_from_slice(&self.mac);
        out[207..211].copy_from_slice(&self.bind_ip);
        out[211] = self.bind_index;
        out[212] = self.status2;
        out[213..217].copy_from_slice(&self.good_output_b);
        out[217] = self.status3;
        out[218..224].copy_from_slice(&self.default_responder_uid);
        out[224..226].copy_from_slice(&self.user.to_be_bytes());
        out[226..228].copy_from_slice(&self.refresh_rate.to_be_bytes());
        out[228] = self.background_queue_policy;
        // 229..239 filler
        Ok(ART_POLL_REPLY_LEN)
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        check_header(buf, OP_POLL_REPLY, ART_POLL_REPLY_LEN)?;
        let arr = |at: usize| -> [u8; 4] { [buf[at], buf[at + 1], buf[at + 2], buf[at + 3]] };
        let be = |at: usize| u16::from_be_bytes([buf[at], buf[at + 1]]);
        let le = |at: usize| u16::from_le_bytes([buf[at], buf[at + 1]]);
        let mut short_name = [0u8; 18];
        short_name.copy_from_slice(&buf[26..44]);
        let mut long_name = [0u8; 64];
        long_name.copy_from_slice(&buf[44..108]);
        let mut node_report = [0u8; 64];
        node_report.copy_from_slice(&buf[108..172]);
        let mut mac = [0u8; 6];
        mac.copy_from_slice(&buf[201..207]);
        let mut uid = [0u8; 6];
        uid.copy_from_slice(&buf[218..224]);
        Ok(Self {
            ip_address: arr(10),
            port: le(14),
            firmware_version: be(16),
            net_switch: buf[18],
            sub_switch: buf[19],
            oem: be(20),
            ubea_version: buf[22],
            status1: buf[23],
            esta_manufacturer: le(24),
            short_name,
            long_name,
            node_report,
            num_ports: be(172),
            port_types: arr(174),
            good_input: arr(178),
            good_output_a: arr(182),
            sw_in: arr(186),
            sw_out: arr(190),
            acn_priority: buf[194],
            sw_macro: buf[195],
            sw_remote: buf[196],
            style: buf[200],
            mac,
            bind_ip: arr(207),
            bind_index: buf[211],
            status2: buf[212],
            good_output_b: arr(213),
            status3: buf[217],
            default_responder_uid: uid,
            user: be(224),
            refresh_rate: be(226),
            background_queue_policy: buf[228],
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dmx(len: u16) -> ArtDmx {
        ArtDmx {
            sequence: 5,
            physical: 1,
            port_address: 0x1234,
            length: len,
        }
    }

    #[test]
    fn art_dmx_layout_mixed_endianness() {
        let data = [0xAA; 4];
        let mut buf = [0u8; 64];
        let n = dmx(4).encode(&data, &mut buf).unwrap();
        assert_eq!(n, 22);
        assert_eq!(&buf[..8], b"Art-Net\0");
        assert_eq!(&buf[8..10], &[0x00, 0x50]); // opcode LE
        assert_eq!(&buf[10..12], &[0x00, 14]); // version BE
        assert_eq!(buf[12], 5);
        assert_eq!(buf[13], 1);
        assert_eq!(&buf[14..16], &[0x34, 0x12]); // port-address LE
        assert_eq!(&buf[16..18], &[0x00, 0x04]); // length BE
        let (d, s) = ArtDmx::decode(&buf[..n]).unwrap();
        assert_eq!(d, dmx(4));
        assert_eq!(s, &data);
        assert_eq!(opcode(&buf), Ok(OP_DMX));
    }

    #[test]
    fn art_dmx_full_universe() {
        let data: [u8; 512] = core::array::from_fn(|i| i as u8);
        let mut buf = [0u8; 530];
        let n = dmx(512).encode(&data, &mut buf).unwrap();
        assert_eq!(n, 530);
        assert_eq!(&buf[16..18], &[0x02, 0x00]);
        assert_eq!(ArtDmx::decode(&buf).unwrap().1, &data[..]);
    }

    #[test]
    fn art_dmx_rejections() {
        let mut buf = [0u8; 600];
        // Odd, zero and oversize lengths on encode.
        for len in [0u16, 1, 3, 511, 514] {
            let data = [0u8; 600];
            assert!(
                dmx(len).encode(&data[..len as usize], &mut buf).is_err(),
                "len {len}"
            );
        }
        let mut bad = dmx(2);
        bad.port_address = 0x8000;
        assert_eq!(
            bad.encode(&[0, 0], &mut buf),
            Err(DmxError::InvalidPortAddress)
        );
        assert_eq!(
            dmx(4).encode(&[0; 2], &mut buf),
            Err(DmxError::InvalidSlotCount)
        );
        assert_eq!(
            dmx(4).encode(&[0; 4], &mut buf[..21]),
            Err(DmxError::BufferTooSmall)
        );

        let n = dmx(4).encode(&[1, 2, 3, 4], &mut buf).unwrap();
        let good = buf;
        let mutate = |at: usize, v: u8| {
            let mut b = good;
            b[at] = v;
            ArtDmx::decode(&b[..n]).map(|_| ())
        };
        assert_eq!(mutate(0, b'X'), Err(DmxError::BadMagic));
        assert_eq!(mutate(9, 0x20), Err(DmxError::BadOpcode(0x2000)));
        assert_eq!(mutate(11, 13), Err(DmxError::BadVersion));
        assert_eq!(mutate(17, 3), Err(DmxError::InvalidSlotCount)); // odd length
        assert_eq!(mutate(16, 2), Err(DmxError::InvalidSlotCount)); // 0x0204 = 516
        assert_eq!(mutate(15, 0x80), Err(DmxError::InvalidPortAddress));
        assert_eq!(ArtDmx::decode(&good[..n - 1]), Err(DmxError::Truncated));
        assert_eq!(ArtDmx::decode(&good[..9]), Err(DmxError::Truncated));
        // A newer protocol version is fine.
        assert!(mutate(11, 15).is_ok());
    }

    #[test]
    fn port_address_packing() {
        assert_eq!(port_address(0, 0, 0), Ok(0));
        assert_eq!(port_address(0x7F, 0x0F, 0x0F), Ok(0x7FFF));
        assert_eq!(port_address(1, 2, 3), Ok(0x0123));
        assert_eq!(port_address(0x80, 0, 0), Err(DmxError::InvalidPortAddress));
        assert_eq!(port_address(0, 16, 0), Err(DmxError::InvalidPortAddress));
        assert_eq!(port_address(0, 0, 16), Err(DmxError::InvalidPortAddress));
    }

    #[test]
    fn art_poll_round_trip() {
        let p = ArtPoll {
            talk_to_me: 0x06,
            diag_priority: 0x10,
        };
        let mut buf = [0u8; 20];
        assert_eq!(p.encode(&mut buf), Ok(14));
        assert_eq!(&buf[8..10], &[0x00, 0x20]);
        assert_eq!(ArtPoll::decode(&buf[..14]), Ok(p));
        // Longer (v14+ with target ports) packets decode too.
        assert_eq!(ArtPoll::decode(&buf), Ok(p));
        assert_eq!(ArtPoll::decode(&buf[..13]), Err(DmxError::Truncated));
        assert_eq!(p.encode(&mut buf[..13]), Err(DmxError::BufferTooSmall));
        buf[11] = 13;
        assert_eq!(ArtPoll::decode(&buf), Err(DmxError::BadVersion));
    }

    #[test]
    fn art_poll_reply_round_trip_and_offsets() {
        let mut r = ArtPollReply::new(
            [10, 0, 0, 7],
            [1, 2, 3, 4, 5, 6],
            "openmac",
            "OpenMAC DMX node",
        );
        r.firmware_version = 0x0102;
        r.oem = 0xABCD;
        r.esta_manufacturer = 0x7FF0;
        r.num_ports = 1;
        r.port_types[0] = 0x80;
        r.sw_out[0] = 3;
        r.user = 0x1122;
        r.refresh_rate = 44;
        let mut buf = [0u8; 256];
        assert_eq!(r.encode(&mut buf), Ok(239));
        assert_eq!(&buf[8..10], &[0x00, 0x21]);
        assert_eq!(&buf[14..16], &[0x36, 0x19]); // port 6454 LE
        assert_eq!(&buf[16..18], &[0x01, 0x02]); // version BE
        assert_eq!(&buf[20..22], &[0xAB, 0xCD]); // OEM BE
        assert_eq!(&buf[24..26], &[0xF0, 0x7F]); // ESTA LE
        assert_eq!(&buf[26..33], b"openmac");
        assert_eq!(buf[33], 0);
        assert_eq!(&buf[172..174], &[0, 1]); // ports BE
        assert_eq!(&buf[201..207], &[1, 2, 3, 4, 5, 6]);
        assert_eq!(&buf[224..228], &[0x11, 0x22, 0x00, 44]);
        assert_eq!(ArtPollReply::decode(&buf[..239]), Ok(r));
        assert_eq!(ArtPollReply::decode(&buf[..238]), Err(DmxError::Truncated));
        assert_eq!(r.encode(&mut buf[..238]), Err(DmxError::BufferTooSmall));
        buf[9] = 0x50;
        assert_eq!(ArtPollReply::decode(&buf), Err(DmxError::BadOpcode(0x5000)));
    }

    #[test]
    fn names_are_truncated_with_terminator() {
        let r = ArtPollReply::new([0; 4], [0; 6], "0123456789ABCDEFGHIJKL", "x");
        assert_eq!(r.short_name[17], 0);
        assert_eq!(&r.short_name[..17], b"0123456789ABCDEFG");
    }

    #[test]
    fn opcode_rejects_foreign_traffic() {
        assert_eq!(opcode(b"Art-Net\0"), Err(DmxError::Truncated));
        assert_eq!(opcode(b"Art-Net!\x00\x50"), Err(DmxError::BadMagic));
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn encode_vec_matches() {
        let v = dmx(2).encode_vec(&[1, 2]).unwrap();
        assert_eq!(v.len(), 20);
        assert_eq!(ArtDmx::decode(&v).unwrap().0, dmx(2));
    }
}
