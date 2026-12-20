//! ETSI EN 300 744 §4.3.1 energy dispersal PRBS and MPEG-2 TS packet synchroniser.
//!
//! Polynomial: `1 + X^14 + X^15`, seed `0x00A9` (`SR1..SR15 = 100101010000000`).
//! Every 8-packet mux frame (`8 * 188 = 1504` bytes) starts with an inverted sync byte
//! `0xB8` (`!0x47`), followed by 7 packets carrying normal `0x47` sync bytes.
//! The PRBS resets at the start of packet 0 (not applied to `0xB8`), randomises bytes
//! `1..188` of packet 0, clocks with output disabled during each subsequent `0x47` sync
//! byte, and randomises bytes `1..188` of packets `1..7`.

use crate::{DvbtError, DvbtResult};

/// MPEG-2 Transport Stream packet length in bytes.
pub const TS_PACKET_LEN: usize = 188;

/// Standard MPEG-2 TS sync byte (`0x47`).
pub const TS_SYNC_BYTE: u8 = 0x47;

/// Inverted sync byte marking the start of every 8-packet mux frame (`!0x47 = 0xB8`).
pub const TS_SYNC_INVERTED: u8 = 0xB8;

/// Number of TS packets per energy-dispersal mux frame.
pub const MUX_FRAME_PACKETS: usize = 8;

/// Initial 15-bit LFSR state (`SR1..SR15 = 100101010000000`, `0x00A9`).
pub const PRBS_SEED: u16 = 0x00A9;

/// 15-bit LFSR tap mask representing `X^14` and `X^15` (bits 13 and 14).
pub const PRBS_POLY_MASK: u16 = (1 << 13) | (1 << 14);

/// ETSI EN 300 744 §4.3.1 energy-dispersal PRBS generator (self-inverse XOR stream).
#[derive(Debug, Clone, Copy)]
pub struct PrbsDispersal {
    state: u16,
    pkt_in_mux: usize,
    byte_in_pkt: usize,
}

impl Default for PrbsDispersal {
    fn default() -> Self {
        Self::new()
    }
}

impl PrbsDispersal {
    /// Create a fresh PRBS generator aligned to packet 0, byte 0 (`0xB8`).
    #[inline]
    pub const fn new() -> Self {
        Self {
            state: PRBS_SEED,
            pkt_in_mux: 0,
            byte_in_pkt: 0,
        }
    }

    /// Reset to the start of an 8-packet mux frame (`state = 0x00A9`).
    #[inline]
    pub fn reset(&mut self) {
        self.state = PRBS_SEED;
        self.pkt_in_mux = 0;
        self.byte_in_pkt = 0;
    }

    /// Advance the 15-bit LFSR by 8 bits and return the next PRBS byte (MSB first).
    #[inline]
    pub fn next_byte(&mut self) -> u8 {
        let mut out = 0u8;
        let mut s = self.state;
        let mut i = 0;
        while i < 8 {
            let fb = ((s >> 13) ^ (s >> 14)) & 1;
            s = ((s << 1) | fb) & 0x7FFF;
            out = (out << 1) | (fb as u8);
            i += 1;
        }
        self.state = s;
        out
    }

    /// Process a single byte inside an 8-packet TS mux adaptation frame (in place).
    ///
    /// When `is_tx` is `true`, packet 0's `0x47` sync byte is inverted to `0xB8`.
    /// When `is_tx` is `false`, `0xB8` sync bytes are restored to `0x47`.
    pub fn step_byte(&mut self, byte: u8, is_tx: bool) -> u8 {
        let out = if self.byte_in_pkt == 0 {
            if self.pkt_in_mux == 0 {
                // Re-initialise at the start of every 8-packet mux frame; output disabled for sync.
                self.state = PRBS_SEED;
                if is_tx {
                    if byte == TS_SYNC_BYTE { TS_SYNC_INVERTED } else { byte }
                } else if byte == TS_SYNC_INVERTED {
                    TS_SYNC_BYTE
                } else {
                    byte
                }
            } else {
                // Clock PRBS during packets 1..7 sync bytes with XOR output disabled.
                let _ = self.next_byte();
                byte
            }
        } else {
            byte ^ self.next_byte()
        };

        self.byte_in_pkt += 1;
        if self.byte_in_pkt == TS_PACKET_LEN {
            self.byte_in_pkt = 0;
            self.pkt_in_mux += 1;
            if self.pkt_in_mux == MUX_FRAME_PACKETS {
                self.pkt_in_mux = 0;
            }
        }
        out
    }

    /// Randomise (TX) an entire 188-byte TS packet in place, inverting packet 0's sync to `0xB8`.
    pub fn randomise_packet(&mut self, pkt: &mut [u8; TS_PACKET_LEN]) -> DvbtResult<()> {
        if pkt[0] != TS_SYNC_BYTE {
            return Err(DvbtError::TsSyncLost);
        }
        for b in pkt.iter_mut() {
            *b = self.step_byte(*b, true);
        }
        Ok(())
    }

    /// De-randomise (RX) an entire 188-byte packet in place, restoring `0xB8` back to `0x47`.
    ///
    /// Automatically re-synchronises packet phase when a `0xB8` inverted sync byte is seen.
    pub fn derandomise_packet(&mut self, pkt: &mut [u8; TS_PACKET_LEN]) -> DvbtResult<()> {
        if pkt[0] == TS_SYNC_INVERTED {
            self.reset();
        } else if pkt[0] != TS_SYNC_BYTE {
            return Err(DvbtError::TsSyncLost);
        }
        for b in pkt.iter_mut() {
            *b = self.step_byte(*b, false);
        }
        Ok(())
    }

    /// Current packet index inside the 8-packet mux frame (`0..8`).
    #[inline]
    pub const fn mux_packet_index(&self) -> usize {
        self.pkt_in_mux
    }
}

/// Parsed 4-byte MPEG-2 Transport Stream packet header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TsPacketInfo {
    /// Transport error indicator (`true` means uncorrectable corruption).
    pub tei: bool,
    /// Payload unit start indicator.
    pub pusi: bool,
    /// Transport priority bit.
    pub priority: bool,
    /// 13-bit packet identifier (`0x0000` PAT, `0x1FFF` null stuffing).
    pub pid: u16,
    /// 2-bit scrambling control (`0` = clear).
    pub scrambling_ctrl: u8,
    /// 2-bit adaptation field control (`1` payload, `2` adaptation, `3` both).
    pub adaptation_ctrl: u8,
    /// 4-bit continuity counter (`0..=15`).
    pub continuity_counter: u8,
}

impl TsPacketInfo {
    /// Parse and validate a 188-byte clear MPEG-2 TS packet header.
    pub fn parse(pkt: &[u8; TS_PACKET_LEN]) -> DvbtResult<Self> {
        if pkt[0] != TS_SYNC_BYTE {
            return Err(DvbtError::TsSyncLost);
        }
        let b1 = pkt[1];
        let b2 = pkt[2];
        let b3 = pkt[3];
        Ok(Self {
            tei: (b1 & 0x80) != 0,
            pusi: (b1 & 0x40) != 0,
            priority: (b1 & 0x20) != 0,
            pid: (((b1 & 0x1F) as u16) << 8) | (b2 as u16),
            scrambling_ctrl: (b3 >> 6) & 0x03,
            adaptation_ctrl: (b3 >> 4) & 0x03,
            continuity_counter: b3 & 0x0F,
        })
    }

    /// True if this packet is an MPEG-2 null stuffing packet (`PID 0x1FFF`).
    #[inline]
    pub const fn is_null_packet(self) -> bool {
        self.pid == 0x1FFF
    }
}

/// Stateful MPEG-2 TS byte-stream synchroniser (`0x47` / `0xB8`, 188-byte spacing).
#[derive(Debug, Clone, Copy)]
pub struct MpegTsSync {
    lock_threshold: u8,
    consecutive_hits: u8,
    locked: bool,
    accept_inverted_sync: bool,
}

impl MpegTsSync {
    /// Create a new synchroniser requiring `lock_threshold` consecutive valid sync bytes.
    pub const fn new(lock_threshold: u8, accept_inverted_sync: bool) -> Self {
        Self {
            lock_threshold: if lock_threshold == 0 { 1 } else { lock_threshold },
            consecutive_hits: 0,
            locked: false,
            accept_inverted_sync,
        }
    }

    /// Reset lock state.
    pub fn reset(&mut self) {
        self.consecutive_hits = 0;
        self.locked = false;
    }

    /// True once `lock_threshold` consecutive 188-byte-spaced sync bytes have been validated.
    #[inline]
    pub const fn is_locked(&self) -> bool {
        self.locked
    }

    /// Check whether `b` is an accepted TS sync byte.
    #[inline]
    pub const fn is_sync_byte(&self, b: u8) -> bool {
        b == TS_SYNC_BYTE || (self.accept_inverted_sync && b == TS_SYNC_INVERTED)
    }

    /// Scan `stream` for the first byte offset that yields `lock_threshold` consecutive
    /// 188-byte-spaced sync bytes (`0x47`, or `0x47`/`0xB8` when `accept_inverted_sync` is true).
    pub fn find_lock(&mut self, stream: &[u8]) -> Option<usize> {
        let need = self.lock_threshold as usize;
        let min_len = need.saturating_sub(1) * TS_PACKET_LEN + 1;
        if stream.len() < min_len {
            return None;
        }
        let max_start = stream.len() - min_len;
        let mut start = 0;
        while start <= max_start {
            if self.is_sync_byte(stream[start]) {
                let mut ok = true;
                let mut k = 1;
                while k < need {
                    if !self.is_sync_byte(stream[start + k * TS_PACKET_LEN]) {
                        ok = false;
                        break;
                    }
                    k += 1;
                }
                if ok {
                    self.consecutive_hits = self.lock_threshold;
                    self.locked = true;
                    return Some(start);
                }
            }
            start += 1;
        }
        None
    }

    /// Validate the sync byte of a candidate 188-byte packet and update lock tracking.
    pub fn validate_packet(&mut self, pkt: &[u8; TS_PACKET_LEN]) -> DvbtResult<TsPacketInfo> {
        if self.is_sync_byte(pkt[0]) {
            if self.consecutive_hits < u8::MAX {
                self.consecutive_hits += 1;
            }
            if self.consecutive_hits >= self.lock_threshold {
                self.locked = true;
            }
            let mut normalized = *pkt;
            if normalized[0] == TS_SYNC_INVERTED {
                normalized[0] = TS_SYNC_BYTE;
            }
            TsPacketInfo::parse(&normalized)
        } else {
            self.consecutive_hits = 0;
            self.locked = false;
            Err(DvbtError::TsSyncLost)
        }
    }
}
