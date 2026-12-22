//! KISS TNC framing, identical over a serial port or a TCP socket.
//!
//! Frames are `FEND, (port << 4 | command), escaped data, FEND`. Inside the
//! frame `FEND` is sent as `FESC TFEND` and `FESC` as `FESC TFESC`.

use crate::AprsError;

pub const FEND: u8 = 0xC0;
pub const FESC: u8 = 0xDB;
pub const TFEND: u8 = 0xDC;
pub const TFESC: u8 = 0xDD;
/// Command code for a data frame.
pub const CMD_DATA: u8 = 0x00;

/// Encode `data` as one KISS frame. Returns the number of bytes written.
pub fn encode_kiss_frame(
    port: u8,
    cmd: u8,
    data: &[u8],
    out: &mut [u8],
) -> Result<usize, AprsError> {
    if port > 15 {
        return Err(AprsError::KissInvalidPort);
    }
    let mut n = 0;
    let mut put = |b: u8| -> Result<(), AprsError> {
        *out.get_mut(n).ok_or(AprsError::BufferTooSmall)? = b;
        n += 1;
        Ok(())
    };
    put(FEND)?;
    put((port << 4) | (cmd & 0x0F))?;
    for &b in data {
        match b {
            FEND => {
                put(FESC)?;
                put(TFEND)?;
            }
            FESC => {
                put(FESC)?;
                put(TFESC)?;
            }
            _ => put(b)?,
        }
    }
    put(FEND)?;
    Ok(n)
}

/// A decoded KISS frame, borrowed from the decoder.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KissFrame<'a> {
    pub port: u8,
    pub cmd: u8,
    pub data: &'a [u8],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    /// Waiting for the first `FEND`, or resynchronising after an error.
    Hunt,
    InFrame,
    Escape,
}

/// Streaming KISS decoder with `MAX` bytes of storage (command byte
/// included). Safe to feed one byte at a time.
#[derive(Debug, Clone)]
pub struct KissDecoder<const MAX: usize = 512> {
    state: State,
    len: usize,
    buf: [u8; MAX],
}

impl<const MAX: usize> Default for KissDecoder<MAX> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const MAX: usize> KissDecoder<MAX> {
    /// A decoder waiting for a frame start.
    pub const fn new() -> Self {
        Self { state: State::Hunt, len: 0, buf: [0; MAX] }
    }

    /// Feed one byte. Returns a frame when one completes, or an error when
    /// a corrupt frame is discarded (decoding resynchronises on the next
    /// `FEND`).
    pub fn push_byte(&mut self, b: u8) -> Option<Result<KissFrame<'_>, AprsError>> {
        match (self.state, b) {
            (State::Hunt, FEND) => {
                self.state = State::InFrame;
                self.len = 0;
                None
            }
            (State::Hunt, _) => None,
            (State::InFrame, FEND) => {
                let n = self.len;
                self.len = 0;
                if n == 0 {
                    return None;
                }
                Some(Ok(KissFrame {
                    port: self.buf[0] >> 4,
                    cmd: self.buf[0] & 0x0F,
                    data: &self.buf[1..n],
                }))
            }
            (State::Escape, FEND) => {
                // Trailing FESC: the frame is corrupt, but this FEND still
                // starts the next frame.
                self.state = State::InFrame;
                self.len = 0;
                Some(Err(AprsError::KissBadEscape))
            }
            (State::InFrame, FESC) => {
                self.state = State::Escape;
                None
            }
            (State::Escape, TFEND) => self.store(FEND),
            (State::Escape, TFESC) => self.store(FESC),
            (State::Escape, _) => {
                self.state = State::Hunt;
                self.len = 0;
                Some(Err(AprsError::KissBadEscape))
            }
            (State::InFrame, _) => self.store(b),
        }
    }

    fn store(&mut self, b: u8) -> Option<Result<KissFrame<'_>, AprsError>> {
        self.state = State::InFrame;
        if self.len == MAX {
            self.state = State::Hunt;
            self.len = 0;
            return Some(Err(AprsError::FrameTooLong));
        }
        self.buf[self.len] = b;
        self.len += 1;
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    type Item = Result<(u8, u8, Vec<u8>), AprsError>;

    fn feed<const M: usize>(d: &mut KissDecoder<M>, bytes: &[u8]) -> Vec<Item> {
        let mut v = Vec::new();
        for &b in bytes {
            if let Some(r) = d.push_byte(b) {
                v.push(r.map(|f| (f.port, f.cmd, f.data.to_vec())));
            }
        }
        v
    }

    #[test]
    fn encode_escapes_and_round_trips_byte_by_byte() {
        let data = [1, FEND, 2, FESC, 3, TFEND, TFESC];
        let mut out = [0u8; 32];
        let n = encode_kiss_frame(2, CMD_DATA, &data, &mut out).unwrap();
        assert_eq!(&out[..4], &[FEND, 0x20, 1, FESC]);
        let mut d = KissDecoder::<64>::new();
        let r = feed(&mut d, &out[..n]);
        assert_eq!(r, std::vec![Ok((2, 0, data.to_vec()))]);
    }

    #[test]
    fn invalid_port_and_small_buffer() {
        let mut out = [0u8; 4];
        assert_eq!(encode_kiss_frame(16, 0, b"", &mut out), Err(AprsError::KissInvalidPort));
        assert_eq!(encode_kiss_frame(0, 0, b"abc", &mut out), Err(AprsError::BufferTooSmall));
        assert_eq!(encode_kiss_frame(0, 0, &[FEND; 2], &mut out), Err(AprsError::BufferTooSmall));
    }

    #[test]
    fn trailing_fesc_discards_and_resyncs() {
        let mut d = KissDecoder::<32>::new();
        let r = feed(&mut d, &[FEND, 0x00, 1, 2, FESC, FEND, 0x00, 9, FEND]);
        assert_eq!(r, std::vec![Err(AprsError::KissBadEscape), Ok((0, 0, std::vec![9]))]);
    }

    #[test]
    fn fesc_followed_by_invalid_byte_discards_until_next_fend() {
        let mut d = KissDecoder::<32>::new();
        let r = feed(&mut d, &[FEND, 0x00, FESC, 0x00, 7, 7, FEND, FEND, 0x10, 5, FEND]);
        assert_eq!(r, std::vec![Err(AprsError::KissBadEscape), Ok((1, 0, std::vec![5]))]);
    }

    #[test]
    fn overflow_then_resync_and_idle_fends() {
        let mut d = KissDecoder::<4>::new();
        let r = feed(&mut d, &[1, 2, FEND, FEND, FEND, 0, 1, 2, 3, 4, 5, 6, FEND, FEND, 0, 8, FEND]);
        assert_eq!(r, std::vec![Err(AprsError::FrameTooLong), Ok((0, 0, std::vec![8]))]);
    }

    #[test]
    fn command_nibble_and_empty_data() {
        let mut d = KissDecoder::<8>::new();
        let r = feed(&mut d, &[FEND, 0x31, FEND]);
        assert_eq!(r, std::vec![Ok((3, 1, std::vec![]))]);
    }
}
