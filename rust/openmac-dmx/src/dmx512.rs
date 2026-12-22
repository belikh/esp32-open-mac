//! DMX512-A (ANSI E1.11) framing.
//!
//! A frame on the wire is: break, mark-after-break (MAB), a start code slot, then up to 512 data
//! slots, each sent as one start bit, eight data bits (least significant first) and two stop
//! bits (`250_000 bps 8N2`, 44 us per slot).

use crate::{DmxError, Result};

/// Line rate.
pub const DMX_BAUD: u32 = 250_000;
/// Duration of one 11-bit slot at [`DMX_BAUD`].
pub const SLOT_US: u32 = 44;
/// Maximum data slots after the start code.
pub const MAX_SLOTS: usize = 512;

/// Minimum break a transmitter must generate.
pub const TX_BREAK_MIN_US: u32 = 92;
/// Minimum mark-after-break a transmitter must generate.
pub const TX_MAB_MIN_US: u32 = 12;
/// Shortest break a receiver must accept.
pub const RX_BREAK_MIN_US: u32 = 88;
/// Shortest mark-after-break a receiver must accept.
pub const RX_MAB_MIN_US: u32 = 8;
/// Longest mark-after-break a transmitter may generate (1 s).
pub const MAB_MAX_US: u32 = 1_000_000;

/// Null start code: dimmer level data.
pub const START_CODE_NULL: u8 = 0x00;
/// ASCII text packet.
pub const START_CODE_TEXT: u8 = 0x17;
/// Test packet.
pub const START_CODE_TEST: u8 = 0x55;
/// Remote device management.
pub const START_CODE_RDM: u8 = 0xCC;
/// System information packet.
pub const START_CODE_SIP: u8 = 0xCF;

/// Classified start code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StartCode {
    Null,
    Text,
    Test,
    Rdm,
    Sip,
    /// Any other value (manufacturer or reserved).
    Other(u8),
}

impl StartCode {
    pub const fn from_u8(v: u8) -> Self {
        match v {
            START_CODE_NULL => Self::Null,
            START_CODE_TEXT => Self::Text,
            START_CODE_TEST => Self::Test,
            START_CODE_RDM => Self::Rdm,
            START_CODE_SIP => Self::Sip,
            other => Self::Other(other),
        }
    }

    pub const fn to_u8(self) -> u8 {
        match self {
            Self::Null => START_CODE_NULL,
            Self::Text => START_CODE_TEXT,
            Self::Test => START_CODE_TEST,
            Self::Rdm => START_CODE_RDM,
            Self::Sip => START_CODE_SIP,
            Self::Other(v) => v,
        }
    }
}

/// Check a transmitter's planned break and MAB against E1.11.
pub const fn check_tx_timing(break_us: u32, mab_us: u32) -> Result<()> {
    if break_us < TX_BREAK_MIN_US {
        return Err(DmxError::BreakTooShort);
    }
    if mab_us < TX_MAB_MIN_US {
        return Err(DmxError::MabTooShort);
    }
    if mab_us > MAB_MAX_US {
        return Err(DmxError::MabTooLong);
    }
    Ok(())
}

/// Check a break and MAB measured by a receiver. Receivers must tolerate the shorter limits.
pub const fn check_rx_timing(break_us: u32, mab_us: u32) -> Result<()> {
    if break_us < RX_BREAK_MIN_US {
        return Err(DmxError::BreakTooShort);
    }
    if mab_us < RX_MAB_MIN_US {
        return Err(DmxError::MabTooShort);
    }
    Ok(())
}

/// Time on the wire for a frame of `slots` data slots (excluding break and MAB), in microseconds.
pub const fn frame_data_us(slots: usize) -> u32 {
    (slots as u32 + 1) * SLOT_US
}

/// One DMX packet: a start code and `1..=512` data slots.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DmxFrame {
    pub start_code: u8,
    slots: [u8; MAX_SLOTS],
    len: u16,
}

impl DmxFrame {
    /// Build a frame from a start code and slot data.
    pub fn new(start_code: u8, slots: &[u8]) -> Result<Self> {
        if slots.is_empty() || slots.len() > MAX_SLOTS {
            return Err(DmxError::InvalidSlotCount);
        }
        let mut frame = Self {
            start_code,
            slots: [0; MAX_SLOTS],
            len: slots.len() as u16,
        };
        frame.slots[..slots.len()].copy_from_slice(slots);
        Ok(frame)
    }

    /// Number of data slots.
    pub fn len(&self) -> usize {
        self.len as usize
    }

    /// Always `false`: a frame holds at least one slot.
    pub fn is_empty(&self) -> bool {
        false
    }

    /// The data slots.
    pub fn slots(&self) -> &[u8] {
        &self.slots[..self.len as usize]
    }

    /// Classified start code.
    pub fn start(&self) -> StartCode {
        StartCode::from_u8(self.start_code)
    }

    /// Encode the serial byte stream that follows the break and MAB: start code then slots.
    pub fn encode(&self, out: &mut [u8]) -> Result<usize> {
        let n = self.len() + 1;
        if out.len() < n {
            return Err(DmxError::BufferTooSmall);
        }
        out[0] = self.start_code;
        out[1..n].copy_from_slice(self.slots());
        Ok(n)
    }

    /// Decode the byte stream that follows a break: start code then `1..=512` slots.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let (&start_code, slots) = bytes.split_first().ok_or(DmxError::Truncated)?;
        Self::new(start_code, slots)
    }

    /// `encode` into a freshly allocated vector.
    #[cfg(feature = "alloc")]
    pub fn encode_vec(&self) -> alloc::vec::Vec<u8> {
        let mut v = alloc::vec![0u8; self.len() + 1];
        let n = self.encode(&mut v).unwrap_or(0);
        v.truncate(n);
        v
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RxState {
    Idle,
    AfterBreak,
    Receiving,
}

/// Receive-side framer. Feed it the events a UART front end reports: a break with its measured
/// length, the following MAB, then bytes.
///
/// Frames are delimited by the next break. A frame longer than 512 slots is an error and the
/// framer drops back to idle until the next break.
#[derive(Clone, Debug)]
pub struct DmxRxFramer {
    state: RxState,
    start_code: u8,
    slots: [u8; MAX_SLOTS],
    len: usize,
    frames: u32,
    errors: u32,
}

impl DmxRxFramer {
    pub const fn new() -> Self {
        Self {
            state: RxState::Idle,
            start_code: 0,
            slots: [0; MAX_SLOTS],
            len: 0,
            frames: 0,
            errors: 0,
        }
    }

    /// Frames completed so far.
    pub const fn frames(&self) -> u32 {
        self.frames
    }

    /// Frames rejected so far.
    pub const fn errors(&self) -> u32 {
        self.errors
    }

    /// Report a break of `break_us` microseconds. Any frame in progress is discarded; use
    /// [`DmxRxFramer::take_frame`] first to collect it. A short break is rejected and leaves the
    /// framer idle.
    pub fn on_break(&mut self, break_us: u32) -> Result<()> {
        self.len = 0;
        if break_us < RX_BREAK_MIN_US {
            self.state = RxState::Idle;
            self.errors = self.errors.wrapping_add(1);
            return Err(DmxError::BreakTooShort);
        }
        self.state = RxState::AfterBreak;
        Ok(())
    }

    /// Report the mark-after-break that followed the break.
    pub fn on_mab(&mut self, mab_us: u32) -> Result<()> {
        if self.state != RxState::AfterBreak {
            return Err(DmxError::NoFrame);
        }
        if mab_us < RX_MAB_MIN_US {
            self.state = RxState::Idle;
            self.errors = self.errors.wrapping_add(1);
            return Err(DmxError::MabTooShort);
        }
        // Stay in `AfterBreak` until the start code arrives.
        Ok(())
    }

    /// Feed one received byte.
    pub fn push_byte(&mut self, byte: u8) -> Result<()> {
        match self.state {
            RxState::Idle => Err(DmxError::NoFrame),
            RxState::AfterBreak => {
                self.start_code = byte;
                self.len = 0;
                self.state = RxState::Receiving;
                Ok(())
            }
            RxState::Receiving => {
                if self.len >= MAX_SLOTS {
                    self.state = RxState::Idle;
                    self.errors = self.errors.wrapping_add(1);
                    return Err(DmxError::InvalidSlotCount);
                }
                self.slots[self.len] = byte;
                self.len += 1;
                Ok(())
            }
        }
    }

    /// Finish the frame in progress (call when the next break begins or the line goes idle).
    /// Fails with [`DmxError::InvalidSlotCount`] for a start code with no slots.
    pub fn take_frame(&mut self) -> Result<DmxFrame> {
        if self.state != RxState::Receiving {
            return Err(DmxError::NoFrame);
        }
        self.state = RxState::Idle;
        let result = DmxFrame::new(self.start_code, &self.slots[..self.len]);
        self.len = 0;
        match result {
            Ok(frame) => {
                self.frames = self.frames.wrapping_add(1);
                Ok(frame)
            }
            Err(e) => {
                self.errors = self.errors.wrapping_add(1);
                Err(e)
            }
        }
    }
}

impl Default for DmxRxFramer {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tx_timing_limits() {
        assert!(check_tx_timing(92, 12).is_ok());
        assert_eq!(check_tx_timing(91, 12), Err(DmxError::BreakTooShort));
        assert_eq!(check_tx_timing(92, 11), Err(DmxError::MabTooShort));
        assert_eq!(
            check_tx_timing(92, MAB_MAX_US + 1),
            Err(DmxError::MabTooLong)
        );
    }

    #[test]
    fn rx_timing_limits() {
        assert!(check_rx_timing(88, 8).is_ok());
        assert_eq!(check_rx_timing(87, 8), Err(DmxError::BreakTooShort));
        assert_eq!(check_rx_timing(88, 7), Err(DmxError::MabTooShort));
        // A conforming transmitter always satisfies the receiver.
        assert!(check_rx_timing(TX_BREAK_MIN_US, TX_MAB_MIN_US).is_ok());
    }

    #[test]
    fn start_codes_round_trip() {
        for v in 0..=255u8 {
            assert_eq!(StartCode::from_u8(v).to_u8(), v);
        }
        assert_eq!(StartCode::from_u8(0xCC), StartCode::Rdm);
        assert_eq!(StartCode::from_u8(0xCF), StartCode::Sip);
        assert_eq!(StartCode::from_u8(0x17), StartCode::Text);
        assert_eq!(StartCode::from_u8(0x55), StartCode::Test);
        assert_eq!(StartCode::from_u8(0x01), StartCode::Other(1));
    }

    #[test]
    fn frame_round_trip_and_limits() {
        let data: [u8; 512] = core::array::from_fn(|i| i as u8);
        let f = DmxFrame::new(0, &data).unwrap();
        let mut buf = [0u8; 513];
        assert_eq!(f.encode(&mut buf), Ok(513));
        assert_eq!(DmxFrame::decode(&buf).unwrap(), f);
        assert_eq!(f.start(), StartCode::Null);
        assert_eq!(DmxFrame::new(0, &[]), Err(DmxError::InvalidSlotCount));
        assert_eq!(DmxFrame::new(0, &[0; 513]), Err(DmxError::InvalidSlotCount));
        assert_eq!(DmxFrame::decode(&[]), Err(DmxError::Truncated));
        assert_eq!(DmxFrame::decode(&[0]), Err(DmxError::InvalidSlotCount));
        let mut small = [0u8; 512];
        assert_eq!(f.encode(&mut small), Err(DmxError::BufferTooSmall));
        assert_eq!(frame_data_us(512), 513 * 44);
    }

    #[test]
    fn framer_receives_frames() {
        let mut r = DmxRxFramer::new();
        assert_eq!(r.push_byte(0), Err(DmxError::NoFrame));
        r.on_break(100).unwrap();
        r.on_mab(12).unwrap();
        for b in [0u8, 10, 20, 30] {
            r.push_byte(b).unwrap();
        }
        let f = r.take_frame().unwrap();
        assert_eq!(f.slots(), &[10, 20, 30]);
        assert_eq!(r.frames(), 1);
        assert_eq!(r.take_frame(), Err(DmxError::NoFrame));
    }

    #[test]
    fn framer_rejects_short_break_and_mab() {
        let mut r = DmxRxFramer::new();
        assert_eq!(r.on_break(87), Err(DmxError::BreakTooShort));
        assert_eq!(r.push_byte(0), Err(DmxError::NoFrame));
        r.on_break(88).unwrap();
        assert_eq!(r.on_mab(7), Err(DmxError::MabTooShort));
        assert_eq!(r.push_byte(0), Err(DmxError::NoFrame));
        assert_eq!(r.on_mab(8), Err(DmxError::NoFrame));
        assert_eq!(r.errors(), 2);
    }

    #[test]
    fn framer_rejects_513_slots_and_empty_frames() {
        let mut r = DmxRxFramer::new();
        r.on_break(100).unwrap();
        r.on_mab(10).unwrap();
        r.push_byte(0).unwrap();
        for _ in 0..512 {
            r.push_byte(1).unwrap();
        }
        assert_eq!(r.push_byte(1), Err(DmxError::InvalidSlotCount));
        assert_eq!(r.take_frame(), Err(DmxError::NoFrame));
        // Exactly 512 slots is accepted.
        r.on_break(100).unwrap();
        r.on_mab(10).unwrap();
        r.push_byte(0).unwrap();
        for _ in 0..512 {
            r.push_byte(1).unwrap();
        }
        assert_eq!(r.take_frame().unwrap().len(), 512);
        // Start code only.
        r.on_break(100).unwrap();
        r.on_mab(10).unwrap();
        r.push_byte(0xCC).unwrap();
        assert_eq!(r.take_frame(), Err(DmxError::InvalidSlotCount));
    }

    #[test]
    fn break_restarts_frame() {
        let mut r = DmxRxFramer::new();
        r.on_break(100).unwrap();
        r.on_mab(10).unwrap();
        r.push_byte(0).unwrap();
        r.push_byte(9).unwrap();
        r.on_break(100).unwrap();
        r.on_mab(10).unwrap();
        r.push_byte(0).unwrap();
        r.push_byte(7).unwrap();
        assert_eq!(r.take_frame().unwrap().slots(), &[7]);
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn encode_vec_matches_encode() {
        let f = DmxFrame::new(0, &[1, 2, 3]).unwrap();
        assert_eq!(f.encode_vec(), alloc::vec![0, 1, 2, 3]);
    }
}
