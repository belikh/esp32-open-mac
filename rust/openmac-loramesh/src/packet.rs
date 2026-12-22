//! MeshCore-compatible wire packet codec.

use crate::MeshError;

/// Maximum encoded LoRa packet length.
pub const MAX_MESH_PACKET_LEN: usize = 255;
/// Maximum number of 1-byte node hashes in `path`.
pub const MAX_PATH_HOPS: usize = 64;
/// Maximum payload bytes carried in a mesh packet.
pub const MAX_PAYLOAD_LEN: usize = 184;

/// Routing mode stored in header bits `[1:0]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum RouteType {
    /// Flood with 4-byte transport codes.
    TransportFlood = 0,
    /// Plain flood without transport codes.
    Flood = 1,
    /// Source-routed direct path without transport codes.
    Direct = 2,
    /// Source-routed direct path with 4-byte transport codes.
    TransportDirect = 3,
}

impl RouteType {
    /// Parses the 2-bit route field.
    pub const fn from_bits(bits: u8) -> Self {
        match bits & 0x03 {
            0 => Self::TransportFlood,
            1 => Self::Flood,
            2 => Self::Direct,
            _ => Self::TransportDirect,
        }
    }

    /// True when the wire packet carries two little-endian `u16` transport codes.
    pub const fn has_transport_codes(self) -> bool {
        matches!(self, Self::TransportFlood | Self::TransportDirect)
    }

    /// True for flood variants.
    pub const fn is_flood(self) -> bool {
        matches!(self, Self::TransportFlood | Self::Flood)
    }

    /// True for direct variants.
    pub const fn is_direct(self) -> bool {
        matches!(self, Self::Direct | Self::TransportDirect)
    }
}

/// Payload type stored in header bits `[5:2]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum PayloadType {
    /// Request to a peer.
    Req = 0x0,
    /// Response to a request.
    Response = 0x1,
    /// Direct text message.
    TxtMsg = 0x2,
    /// Acknowledgement.
    Ack = 0x3,
    /// Node advertisement.
    Advert = 0x4,
    /// Group text message.
    GrpTxt = 0x5,
    /// Group data message.
    GrpData = 0x6,
    /// Anonymous request.
    AnonReq = 0x7,
    /// Path return message.
    Path = 0x8,
    /// Trace packet.
    Trace = 0x9,
    /// Raw custom payload.
    RawCustom = 0xF,
}

impl PayloadType {
    /// Parses the 4-bit payload type nibble. Rejects reserved values `0xA..=0xE`.
    pub const fn from_nibble(n: u8) -> Result<Self, MeshError> {
        match n & 0x0F {
            0x0 => Ok(Self::Req),
            0x1 => Ok(Self::Response),
            0x2 => Ok(Self::TxtMsg),
            0x3 => Ok(Self::Ack),
            0x4 => Ok(Self::Advert),
            0x5 => Ok(Self::GrpTxt),
            0x6 => Ok(Self::GrpData),
            0x7 => Ok(Self::AnonReq),
            0x8 => Ok(Self::Path),
            0x9 => Ok(Self::Trace),
            0xF => Ok(Self::RawCustom),
            other => Err(MeshError::InvalidPayloadType(other)),
        }
    }
}

/// Zero-heap decoded MeshCore packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MeshPacket {
    /// Route mode.
    pub route_type: RouteType,
    /// Payload type.
    pub payload_type: PayloadType,
    /// Payload format version (only `0` = V1 is accepted).
    pub version: u8,
    /// Optional little-endian transport codes (`[code0, code1]`).
    pub transport_codes: Option<[u16; 2]>,
    /// Number of valid hop hashes in `path`.
    pub path_len: u8,
    /// Node hashes traversed (flood) or remaining (direct).
    pub path: [u8; MAX_PATH_HOPS],
    /// Number of valid payload bytes.
    pub payload_len: usize,
    /// Packet payload bytes.
    pub payload: [u8; MAX_PAYLOAD_LEN],
}

impl Default for MeshPacket {
    fn default() -> Self {
        Self {
            route_type: RouteType::Flood,
            payload_type: PayloadType::TxtMsg,
            version: 0,
            transport_codes: None,
            path_len: 0,
            path: [0; MAX_PATH_HOPS],
            payload_len: 0,
            payload: [0; MAX_PAYLOAD_LEN],
        }
    }
}

impl MeshPacket {
    /// Builds a new V1 packet with validated length limits.
    pub fn new(
        route_type: RouteType,
        payload_type: PayloadType,
        transport_codes: Option<[u16; 2]>,
        path: &[u8],
        payload: &[u8],
    ) -> Result<Self, MeshError> {
        if path.len() > MAX_PATH_HOPS {
            return Err(MeshError::PathTooLong);
        }
        if payload.len() > MAX_PAYLOAD_LEN {
            return Err(MeshError::PayloadTooLarge);
        }
        if route_type.has_transport_codes() && transport_codes.is_none() {
            return Err(MeshError::InvalidArg);
        }
        let mut pkt = Self {
            route_type,
            payload_type,
            version: 0,
            transport_codes: if route_type.has_transport_codes() {
                transport_codes
            } else {
                None
            },
            path_len: path.len() as u8,
            path: [0; MAX_PATH_HOPS],
            payload_len: payload.len(),
            payload: [0; MAX_PAYLOAD_LEN],
        };
        pkt.path[..path.len()].copy_from_slice(path);
        pkt.payload[..payload.len()].copy_from_slice(payload);
        Ok(pkt)
    }

    /// Active path slice.
    pub fn path(&self) -> &[u8] {
        &self.path[..usize::from(self.path_len)]
    }

    /// Active payload slice.
    pub fn payload(&self) -> &[u8] {
        &self.payload[..self.payload_len]
    }

    /// Encodes the packet header byte.
    pub const fn header_byte(&self) -> u8 {
        ((self.version & 0x03) << 6)
            | ((self.payload_type as u8 & 0x0F) << 2)
            | (self.route_type as u8 & 0x03)
    }

    /// Encoded wire length in bytes.
    pub const fn encoded_len(&self) -> usize {
        let tc = if self.route_type.has_transport_codes() {
            4
        } else {
            0
        };
        1 + tc + 1 + self.path_len as usize + self.payload_len
    }

    /// Returns the immutable end-to-end header bytes used as CCM AAD (excludes
    /// `route_type`, `transport_codes` and mutable `path`).
    pub const fn immutable_aad(&self) -> [u8; 2] {
        [self.payload_type as u8, self.version]
    }

    /// Encodes into `out`, returning the number of bytes written.
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, MeshError> {
        if self.version != 0 {
            return Err(MeshError::UnsupportedVersion(self.version));
        }
        if usize::from(self.path_len) > MAX_PATH_HOPS {
            return Err(MeshError::PathTooLong);
        }
        if self.payload_len > MAX_PAYLOAD_LEN {
            return Err(MeshError::PayloadTooLarge);
        }
        let total = self.encoded_len();
        if total > MAX_MESH_PACKET_LEN {
            return Err(MeshError::PacketTooLarge);
        }
        if out.len() < total {
            return Err(MeshError::BufferTooSmall);
        }
        let mut pos = 0;
        out[pos] = self.header_byte();
        pos += 1;
        if self.route_type.has_transport_codes() {
            let [c0, c1] = self.transport_codes.ok_or(MeshError::InvalidArg)?;
            out[pos..pos + 2].copy_from_slice(&c0.to_le_bytes());
            out[pos + 2..pos + 4].copy_from_slice(&c1.to_le_bytes());
            pos += 4;
        }
        out[pos] = self.path_len;
        pos += 1;
        let plen = usize::from(self.path_len);
        out[pos..pos + plen].copy_from_slice(&self.path[..plen]);
        pos += plen;
        out[pos..pos + self.payload_len].copy_from_slice(&self.payload[..self.payload_len]);
        Ok(total)
    }

    /// Decodes a wire packet strictly checking header, transport codes and lengths.
    pub fn decode(raw: &[u8]) -> Result<Self, MeshError> {
        if raw.len() > MAX_MESH_PACKET_LEN {
            return Err(MeshError::PacketTooLarge);
        }
        if raw.len() < 2 {
            return Err(MeshError::Truncated);
        }
        let hdr = raw[0];
        let route_type = RouteType::from_bits(hdr);
        let payload_type = PayloadType::from_nibble((hdr >> 2) & 0x0F)?;
        let version = (hdr >> 6) & 0x03;
        if version != 0 {
            return Err(MeshError::UnsupportedVersion(version));
        }
        let mut pos = 1;
        let transport_codes = if route_type.has_transport_codes() {
            if raw.len() < pos + 4 {
                return Err(MeshError::Truncated);
            }
            let c0 = u16::from_le_bytes([raw[pos], raw[pos + 1]]);
            let c1 = u16::from_le_bytes([raw[pos + 2], raw[pos + 3]]);
            pos += 4;
            Some([c0, c1])
        } else {
            None
        };
        if raw.len() < pos + 1 {
            return Err(MeshError::Truncated);
        }
        let path_len = raw[pos];
        pos += 1;
        if usize::from(path_len) > MAX_PATH_HOPS {
            return Err(MeshError::PathTooLong);
        }
        let plen = usize::from(path_len);
        if raw.len() < pos + plen {
            return Err(MeshError::Truncated);
        }
        let mut path = [0u8; MAX_PATH_HOPS];
        path[..plen].copy_from_slice(&raw[pos..pos + plen]);
        pos += plen;
        let payload_len = raw.len() - pos;
        if payload_len > MAX_PAYLOAD_LEN {
            return Err(MeshError::PayloadTooLarge);
        }
        let mut payload = [0u8; MAX_PAYLOAD_LEN];
        payload[..payload_len].copy_from_slice(&raw[pos..]);
        Ok(Self {
            route_type,
            payload_type,
            version,
            transport_codes,
            path_len,
            path,
            payload_len,
            payload,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_flood_and_transport_direct() {
        let p = MeshPacket::new(
            RouteType::TransportFlood,
            PayloadType::Advert,
            Some([0x1234, 0xABCD]),
            &[0x11, 0x22, 0x33],
            b"hello-mesh",
        )
        .unwrap();
        let mut buf = [0u8; MAX_MESH_PACKET_LEN];
        let n = p.encode(&mut buf).unwrap();
        let d = MeshPacket::decode(&buf[..n]).unwrap();
        assert_eq!(d, p);
        assert_eq!(d.transport_codes, Some([0x1234, 0xABCD]));
        assert_eq!(d.path(), &[0x11, 0x22, 0x33]);
        assert_eq!(d.payload(), b"hello-mesh");
    }

    #[test]
    fn rejects_reserved_payload_types_and_versions() {
        for bad in 0x0A..=0x0Eu8 {
            let hdr = (bad << 2) | (RouteType::Flood as u8);
            assert_eq!(
                MeshPacket::decode(&[hdr, 0]),
                Err(MeshError::InvalidPayloadType(bad))
            );
        }
        for ver in 1..=3u8 {
            let hdr = (ver << 6) | ((PayloadType::TxtMsg as u8) << 2) | 1;
            assert_eq!(
                MeshPacket::decode(&[hdr, 0]),
                Err(MeshError::UnsupportedVersion(ver))
            );
        }
    }

    #[test]
    fn rejects_path_too_long_and_truncated_transport_codes() {
        let hdr_tf = ((PayloadType::TxtMsg as u8) << 2) | (RouteType::TransportFlood as u8);
        assert_eq!(MeshPacket::decode(&[hdr_tf, 0x01, 0x02]), Err(MeshError::Truncated));
        let hdr_f = ((PayloadType::TxtMsg as u8) << 2) | (RouteType::Flood as u8);
        assert_eq!(MeshPacket::decode(&[hdr_f, 65]), Err(MeshError::PathTooLong));
        assert_eq!(MeshPacket::decode(&[hdr_f, 3, 1, 2]), Err(MeshError::Truncated));
    }

    #[test]
    fn rejects_oversize_payload_and_short_output() {
        let big = [0u8; MAX_PAYLOAD_LEN + 1];
        assert_eq!(
            MeshPacket::new(RouteType::Direct, PayloadType::RawCustom, None, &[], &big),
            Err(MeshError::PayloadTooLarge)
        );
        let p = MeshPacket::new(RouteType::Flood, PayloadType::Ack, None, &[1, 2], b"ok").unwrap();
        let mut tiny = [0u8; 3];
        assert_eq!(p.encode(&mut tiny), Err(MeshError::BufferTooSmall));
    }
}
