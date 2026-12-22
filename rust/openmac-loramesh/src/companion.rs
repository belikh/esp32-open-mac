//! Streaming MeshCore companion serial framing (`<` host->radio, `>` radio->host).

use crate::MeshError;

/// Host-to-radio frame start marker (`'<'`).
pub const MARKER_HOST_TO_RADIO: u8 = 0x3C;
/// Radio-to-host frame start marker (`'>'`).
pub const MARKER_RADIO_TO_HOST: u8 = 0x3E;
/// Maximum companion frame payload length.
pub const MAX_COMPANION_FRAME: usize = 256;

/// Direction of a companion serial frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompanionDir {
    /// Host to radio (`0x3C`).
    HostToRadio,
    /// Radio to host (`0x3E`).
    RadioToHost,
}

impl CompanionDir {
    /// Marker byte on the wire.
    pub const fn marker(self) -> u8 {
        match self {
            Self::HostToRadio => MARKER_HOST_TO_RADIO,
            Self::RadioToHost => MARKER_RADIO_TO_HOST,
        }
    }

    /// Parses a marker byte.
    pub const fn from_marker(b: u8) -> Option<Self> {
        match b {
            MARKER_HOST_TO_RADIO => Some(Self::HostToRadio),
            MARKER_RADIO_TO_HOST => Some(Self::RadioToHost),
            _ => None,
        }
    }
}

/// Decoded companion frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompanionFrame {
    /// Frame direction.
    pub dir: CompanionDir,
    /// Valid length (`1..=256`).
    pub len: usize,
    /// Payload bytes.
    pub data: [u8; MAX_COMPANION_FRAME],
}

impl CompanionFrame {
    /// Active payload slice.
    pub fn payload(&self) -> &[u8] {
        &self.data[..self.len]
    }
}

/// Encodes a companion serial frame into `out`.
pub fn encode_companion_frame(
    dir: CompanionDir,
    payload: &[u8],
    out: &mut [u8],
) -> Result<usize, MeshError> {
    if payload.is_empty() || payload.len() > MAX_COMPANION_FRAME {
        return Err(MeshError::InvalidFrame);
    }
    let total = 3 + payload.len();
    if out.len() < total {
        return Err(MeshError::BufferTooSmall);
    }
    let len_bytes = (payload.len() as u16).to_le_bytes();
    out[0] = dir.marker();
    out[1] = len_bytes[0];
    out[2] = len_bytes[1];
    out[3..total].copy_from_slice(payload);
    Ok(total)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DecState {
    Marker,
    LenLo,
    LenHi,
    Payload,
}

/// Byte-at-a-time streaming decoder that resyncs on bad markers or invalid lengths.
#[derive(Debug, Clone)]
pub struct CompanionDecoder {
    state: DecState,
    dir: CompanionDir,
    len_lo: u8,
    expected: usize,
    pos: usize,
    buf: [u8; MAX_COMPANION_FRAME],
}

impl Default for CompanionDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl CompanionDecoder {
    /// Creates an idle decoder.
    pub const fn new() -> Self {
        Self {
            state: DecState::Marker,
            dir: CompanionDir::HostToRadio,
            len_lo: 0,
            expected: 0,
            pos: 0,
            buf: [0; MAX_COMPANION_FRAME],
        }
    }

    /// Resets the decoder to hunt for a start marker.
    pub fn reset(&mut self) {
        self.state = DecState::Marker;
        self.expected = 0;
        self.pos = 0;
    }

    /// Feeds one byte. Returns `Some(frame)` when a complete valid frame arrives.
    pub fn push_byte(&mut self, b: u8) -> Option<CompanionFrame> {
        match self.state {
            DecState::Marker => {
                if let Some(dir) = CompanionDir::from_marker(b) {
                    self.dir = dir;
                    self.state = DecState::LenLo;
                }
                None
            }
            DecState::LenLo => {
                self.len_lo = b;
                self.state = DecState::LenHi;
                None
            }
            DecState::LenHi => {
                let len = usize::from(u16::from_le_bytes([self.len_lo, b]));
                if len == 0 || len > MAX_COMPANION_FRAME {
                    // Resync cleanly; if `b` is itself a valid marker treat it as a start.
                    self.reset();
                    if let Some(dir) = CompanionDir::from_marker(b) {
                        self.dir = dir;
                        self.state = DecState::LenLo;
                    }
                    return None;
                }
                self.expected = len;
                self.pos = 0;
                self.state = DecState::Payload;
                None
            }
            DecState::Payload => {
                self.buf[self.pos] = b;
                self.pos += 1;
                if self.pos == self.expected {
                    let frame = CompanionFrame {
                        dir: self.dir,
                        len: self.expected,
                        data: self.buf,
                    };
                    self.reset();
                    Some(frame)
                } else {
                    None
                }
            }
        }
    }
}

/// Companion command opcodes (host to radio).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CompanionCmd<'a> {
    /// `0x01`: initialise session with client name.
    AppStart(&'a [u8]),
    /// `0x02`: send direct text message (`dest_hash_prefix` + timestamp + text).
    SendTxtMsg {
        /// Peer hash byte prefix.
        dest_prefix: u8,
        /// Unix timestamp (seconds).
        timestamp: u32,
        /// Message bytes.
        text: &'a [u8],
    },
    /// `0x03`: send group channel text message.
    SendChannelTxtMsg {
        /// Channel index.
        channel: u8,
        /// Unix timestamp (seconds).
        timestamp: u32,
        /// Message bytes.
        text: &'a [u8],
    },
    /// `0x04`: request contact list.
    GetContacts,
    /// `0x05`: query device clock.
    GetDeviceTime,
    /// `0x06`: set device clock.
    SetDeviceTime(u32),
}

impl<'a> CompanionCmd<'a> {
    /// Encodes a command payload into `out` (without the `<` framing header).
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, MeshError> {
        match *self {
            Self::AppStart(name) => {
                let n = 1 + name.len();
                if n > MAX_COMPANION_FRAME {
                    return Err(MeshError::InvalidFrame);
                }
                if out.len() < n {
                    return Err(MeshError::BufferTooSmall);
                }
                out[0] = 0x01;
                out[1..n].copy_from_slice(name);
                Ok(n)
            }
            Self::SendTxtMsg {
                dest_prefix,
                timestamp,
                text,
            } => {
                let n = 6 + text.len();
                if n > MAX_COMPANION_FRAME {
                    return Err(MeshError::InvalidFrame);
                }
                if out.len() < n {
                    return Err(MeshError::BufferTooSmall);
                }
                out[0] = 0x02;
                out[1] = dest_prefix;
                out[2..6].copy_from_slice(&timestamp.to_le_bytes());
                out[6..n].copy_from_slice(text);
                Ok(n)
            }
            Self::SendChannelTxtMsg {
                channel,
                timestamp,
                text,
            } => {
                let n = 6 + text.len();
                if n > MAX_COMPANION_FRAME {
                    return Err(MeshError::InvalidFrame);
                }
                if out.len() < n {
                    return Err(MeshError::BufferTooSmall);
                }
                out[0] = 0x03;
                out[1] = channel;
                out[2..6].copy_from_slice(&timestamp.to_le_bytes());
                out[6..n].copy_from_slice(text);
                Ok(n)
            }
            Self::GetContacts => {
                if out.is_empty() {
                    return Err(MeshError::BufferTooSmall);
                }
                out[0] = 0x04;
                Ok(1)
            }
            Self::GetDeviceTime => {
                if out.is_empty() {
                    return Err(MeshError::BufferTooSmall);
                }
                out[0] = 0x05;
                Ok(1)
            }
            Self::SetDeviceTime(ts) => {
                if out.len() < 5 {
                    return Err(MeshError::BufferTooSmall);
                }
                out[0] = 0x06;
                out[1..5].copy_from_slice(&ts.to_le_bytes());
                Ok(5)
            }
        }
    }

    /// Decodes a command payload.
    pub fn decode(data: &'a [u8]) -> Result<Self, MeshError> {
        let Some((&op, rest)) = data.split_first() else {
            return Err(MeshError::Truncated);
        };
        match op {
            0x01 => Ok(Self::AppStart(rest)),
            0x02 => {
                if rest.len() < 5 {
                    return Err(MeshError::Truncated);
                }
                let ts = u32::from_le_bytes([rest[1], rest[2], rest[3], rest[4]]);
                Ok(Self::SendTxtMsg {
                    dest_prefix: rest[0],
                    timestamp: ts,
                    text: &rest[5..],
                })
            }
            0x03 => {
                if rest.len() < 5 {
                    return Err(MeshError::Truncated);
                }
                let ts = u32::from_le_bytes([rest[1], rest[2], rest[3], rest[4]]);
                Ok(Self::SendChannelTxtMsg {
                    channel: rest[0],
                    timestamp: ts,
                    text: &rest[5..],
                })
            }
            0x04 => Ok(Self::GetContacts),
            0x05 => Ok(Self::GetDeviceTime),
            0x06 => {
                if rest.len() < 4 {
                    return Err(MeshError::Truncated);
                }
                Ok(Self::SetDeviceTime(u32::from_le_bytes([
                    rest[0], rest[1], rest[2], rest[3],
                ])))
            }
            _ => Err(MeshError::InvalidFrame),
        }
    }
}

/// Companion event opcodes (radio to host).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CompanionEvent<'a> {
    /// `0x05`: node identity summary.
    SelfInfo {
        /// 1-byte node hash.
        node_hash: u8,
        /// Transmit power setting (dBm).
        tx_power_dbm: i8,
        /// Advertised node name bytes.
        name: &'a [u8],
    },
    /// `0x83`: message waiting in the radio queue.
    MsgWaiting,
    /// `0x88`: raw received radio packet log.
    LogRxData {
        /// SNR in quarter-dB steps.
        snr_q2: i8,
        /// RSSI in dBm.
        rssi_dbm: i8,
        /// Raw packet bytes.
        raw: &'a [u8],
    },
}

impl<'a> CompanionEvent<'a> {
    /// Encodes an event payload into `out` (without the `>` framing header).
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, MeshError> {
        match *self {
            Self::SelfInfo {
                node_hash,
                tx_power_dbm,
                name,
            } => {
                let n = 3 + name.len();
                if n > MAX_COMPANION_FRAME {
                    return Err(MeshError::InvalidFrame);
                }
                if out.len() < n {
                    return Err(MeshError::BufferTooSmall);
                }
                out[0] = 0x05;
                out[1] = node_hash;
                out[2] = tx_power_dbm as u8;
                out[3..n].copy_from_slice(name);
                Ok(n)
            }
            Self::MsgWaiting => {
                if out.is_empty() {
                    return Err(MeshError::BufferTooSmall);
                }
                out[0] = 0x83;
                Ok(1)
            }
            Self::LogRxData {
                snr_q2,
                rssi_dbm,
                raw,
            } => {
                let n = 3 + raw.len();
                if n > MAX_COMPANION_FRAME {
                    return Err(MeshError::InvalidFrame);
                }
                if out.len() < n {
                    return Err(MeshError::BufferTooSmall);
                }
                out[0] = 0x88;
                out[1] = snr_q2 as u8;
                out[2] = rssi_dbm as u8;
                out[3..n].copy_from_slice(raw);
                Ok(n)
            }
        }
    }

    /// Decodes an event payload.
    pub fn decode(data: &'a [u8]) -> Result<Self, MeshError> {
        let Some((&op, rest)) = data.split_first() else {
            return Err(MeshError::Truncated);
        };
        match op {
            0x05 => {
                if rest.len() < 2 {
                    return Err(MeshError::Truncated);
                }
                Ok(Self::SelfInfo {
                    node_hash: rest[0],
                    tx_power_dbm: rest[1] as i8,
                    name: &rest[2..],
                })
            }
            0x83 => Ok(Self::MsgWaiting),
            0x88 => {
                if rest.len() < 2 {
                    return Err(MeshError::Truncated);
                }
                Ok(Self::LogRxData {
                    snr_q2: rest[0] as i8,
                    rssi_dbm: rest[1] as i8,
                    raw: &rest[2..],
                })
            }
            _ => Err(MeshError::InvalidFrame),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stream_resyncs_after_garbage_and_bad_lengths() {
        let mut dec = CompanionDecoder::new();
        let mut wire = [0u8; 32];
        let n = encode_companion_frame(CompanionDir::RadioToHost, &[0x83], &mut wire).unwrap();
        let stream: [&[u8]; 4] = [
            b"junk",
            &[0x3C, 0x00, 0x00], // len == 0
            &[0x3E, 0x01, 0x01], // len == 257 > 256
            &wire[..n],
        ];
        let mut got = None;
        for part in stream {
            for &b in part {
                if let Some(f) = dec.push_byte(b) {
                    got = Some(f);
                }
            }
        }
        let f = got.expect("decoded frame after resync");
        assert_eq!(f.dir, CompanionDir::RadioToHost);
        assert_eq!(f.payload(), &[0x83]);
        assert_eq!(CompanionEvent::decode(f.payload()), Ok(CompanionEvent::MsgWaiting));
    }

    #[test]
    fn rejects_empty_and_oversize_encode() {
        let mut out = [0u8; 300];
        assert_eq!(
            encode_companion_frame(CompanionDir::HostToRadio, &[], &mut out),
            Err(MeshError::InvalidFrame)
        );
        let big = [0u8; 257];
        assert_eq!(
            encode_companion_frame(CompanionDir::HostToRadio, &big, &mut out),
            Err(MeshError::InvalidFrame)
        );
    }

    #[test]
    fn cmd_and_event_roundtrip() {
        let mut buf = [0u8; 64];
        let cmd = CompanionCmd::SendTxtMsg {
            dest_prefix: 0x42,
            timestamp: 1_700_000_000,
            text: b"hi",
        };
        let n = cmd.encode(&mut buf).unwrap();
        assert_eq!(CompanionCmd::decode(&buf[..n]), Ok(cmd));

        let ev = CompanionEvent::LogRxData {
            snr_q2: -12,
            rssi_dbm: -95,
            raw: &[1, 2, 3],
        };
        let n = ev.encode(&mut buf).unwrap();
        assert_eq!(CompanionEvent::decode(&buf[..n]), Ok(ev));
    }
}
