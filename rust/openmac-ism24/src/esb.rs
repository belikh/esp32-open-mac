//! Clean-room Nordic Enhanced ShockBurst (ESB) framing, CRC, deduplication, and lab TX FSM.
//!
//! Matches nRF24L01+ / nRF52 ESB over-the-air layout:
//! - Preamble: 1 byte (`0xAA` if first transmitted address bit is `1`, else `0x55`).
//! - Address: 3..=5 bytes, transmitted MSByte-first / MSBit-first on air (SPI register order
//!   is LSByte-first; both conversions are explicit on [`EsbAddress`]).
//! - Packet Control Field (PCF): 9 bits, MSB-first (`6-bit length 0..=32`, `2-bit PID`, `1-bit NO_ACK`).
//! - Payload: `0..=32` bytes (dynamic payload `DPL` or fixed-length mode).
//! - CRC: optional `CRC-8` (`0x07`, init `0xFF`) or `CRC-16` (`0x1021`, init `0xFFFF`) computed
//!   over Address + 9-bit PCF + Payload.

use crate::gfsk::{DemodStats, GfskConfig, GfskDemodulator, GfskError};
use crate::{is_esp32s3_freq_supported, IqSample};
#[cfg(any(test, feature = "tx-lab"))]
use crate::TxPermitToken;

/// Maximum ESB payload length in bytes.
pub const MAX_PAYLOAD_LEN: usize = 32;
/// Minimum valid ESB address length in bytes.
pub const MIN_ADDR_LEN: usize = 3;
/// Maximum valid ESB address length in bytes.
pub const MAX_ADDR_LEN: usize = 5;
/// Maximum ESB over-the-air frame size in bits (8 preamble + 40 addr + 9 PCF + 256 payload + 16 CRC).
pub const MAX_FRAME_BITS: usize = 8 + MAX_ADDR_LEN * 8 + 9 + MAX_PAYLOAD_LEN * 8 + 16;
/// Maximum number of concurrent RX address pipes (nRF24L01+ style).
pub const MAX_RX_PIPES: usize = 6;
/// Maximum supported RF channel index (`2400 + ch` MHz).
pub const MAX_RF_CHANNEL: u8 = 125;

/// Errors returned by ESB parsing, validation, or TX/RX state machines.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EsbError {
    /// Address length must be 3, 4, or 5 bytes.
    InvalidAddressLen,
    /// Payload length exceeds 32 bytes or violates fixed-length configuration.
    InvalidPayloadLen,
    /// RF channel exceeds `125` (`2525 MHz`).
    InvalidRfChannel,
    /// Too many RX pipes registered (max 6).
    PipeTableFull,
    /// No matching preamble and pipe address was located in the bitstream or IQ slice.
    NoSync,
    /// Frame truncated before PCF, payload, or CRC completed.
    Truncated,
    /// CRC-8 or CRC-16 verification failed.
    CrcMismatch,
    /// Frame matched an already-delivered `(PID, CRC)` pair on the same pipe.
    DuplicatePacket,
    /// Underlying GFSK demodulator or modulator failed.
    Gfsk(GfskError),
    /// Output buffer too small.
    BufferTooSmall,
    /// TX state machine called in an invalid state or with mismatched ACK PID.
    InvalidTxState,
}

impl From<GfskError> for EsbError {
    fn from(e: GfskError) -> Self {
        Self::Gfsk(e)
    }
}

/// ESB air data rate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EsbDataRate {
    /// 1 Mbit/s GFSK (`±160..250 kHz` deviation).
    Rate1Mbps,
    /// 2 Mbit/s GFSK (`±320..500 kHz` deviation).
    Rate2Mbps,
}

/// ESB CRC selection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CrcMode {
    /// No CRC appended (not recommended; dedup falls back to PID only).
    None,
    /// 8-bit CRC (`x^8 + x^2 + x + 1`, poly `0x07`, init `0xFF`).
    Crc8,
    /// 16-bit CRC-CCITT (`x^16 + x^12 + x^5 + 1`, poly `0x1021`, init `0xFFFF`).
    Crc16,
}

impl CrcMode {
    /// Width of the CRC field in bits.
    #[inline]
    pub const fn bit_len(self) -> usize {
        match self {
            Self::None => 0,
            Self::Crc8 => 8,
            Self::Crc16 => 16,
        }
    }
}

/// Payload length handling mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PayloadMode {
    /// Dynamic Payload Length (`DPL`): length `0..=32` taken from the 9-bit PCF.
    Dynamic,
    /// Fixed payload length `0..=32` bytes (validates frame carries `len` bytes).
    Fixed(u8),
}

/// 3–5 byte ESB address stored internally in on-air MSB-first byte order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EsbAddress {
    bytes: [u8; MAX_ADDR_LEN],
    len: u8,
}

impl EsbAddress {
    /// Construct from bytes already in on-air order (MSByte first, MSBit first within each byte).
    pub fn from_on_air_msb(bytes: &[u8]) -> Result<Self, EsbError> {
        if !(MIN_ADDR_LEN..=MAX_ADDR_LEN).contains(&bytes.len()) {
            return Err(EsbError::InvalidAddressLen);
        }
        let mut buf = [0u8; MAX_ADDR_LEN];
        buf[..bytes.len()].copy_from_slice(bytes);
        Ok(Self {
            bytes: buf,
            len: bytes.len() as u8,
        })
    }

    /// Construct from nRF24L01+ SPI register byte order (`TX_ADDR`/`RX_ADDR_Px`, LSByte first).
    pub fn from_register_lsb(bytes: &[u8]) -> Result<Self, EsbError> {
        if !(MIN_ADDR_LEN..=MAX_ADDR_LEN).contains(&bytes.len()) {
            return Err(EsbError::InvalidAddressLen);
        }
        let mut buf = [0u8; MAX_ADDR_LEN];
        for (i, &b) in bytes.iter().rev().enumerate() {
            buf[i] = b;
        }
        Ok(Self {
            bytes: buf,
            len: bytes.len() as u8,
        })
    }

    /// Address bytes in on-air order (MSByte first).
    #[inline]
    pub fn as_on_air_msb(&self) -> &[u8] {
        &self.bytes[..self.len as usize]
    }

    /// Write address bytes in nRF24L01+ SPI register order (LSByte first). Returns address length.
    pub fn to_register_lsb(&self, out: &mut [u8; MAX_ADDR_LEN]) -> usize {
        let n = self.len as usize;
        for i in 0..n {
            out[i] = self.bytes[n - 1 - i];
        }
        n
    }

    /// Address width in bytes (`3`, `4`, or `5`).
    #[inline]
    pub const fn len(&self) -> usize {
        self.len as usize
    }

    /// Always `false` for valid addresses (`len` is `3..=5`).
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Preamble byte matched to the first transmitted address bit (MSBit of MSByte).
    ///
    /// Returns `0xAA` (`10101010`, ending in `0`) when the address starts with `1`,
    /// or `0x55` (`01010101`, ending in `1`) when the address starts with `0`.
    #[inline]
    pub const fn preamble_byte(&self) -> u8 {
        if (self.bytes[0] & 0x80) != 0 {
            0xAA
        } else {
            0x55
        }
    }
}

/// 9-bit ESB Packet Control Field (`length[5:0] | pid[1:0] | no_ack`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EsbPcf {
    /// Payload length (`0..=32` bytes).
    pub length: u8,
    /// 2-bit packet identifier (`0..=3`) for duplicate rejection.
    pub pid: u8,
    /// `true` requests no acknowledgement (`NO_ACK = 1`).
    pub no_ack: bool,
}

impl EsbPcf {
    /// Pack into the low 9 bits of a `u16` (transmitted MSB-first, bit 8 down to bit 0).
    #[inline]
    pub const fn pack9(&self) -> u16 {
        ((self.length as u16 & 0x3F) << 3)
            | ((self.pid as u16 & 0x03) << 1)
            | (self.no_ack as u16)
    }

    /// Unpack from the low 9 bits of `raw`, validating `length <= 32`.
    pub const fn unpack9(raw: u16) -> Result<Self, EsbError> {
        let length = ((raw >> 3) & 0x3F) as u8;
        if length as usize > MAX_PAYLOAD_LEN {
            return Err(EsbError::InvalidPayloadLen);
        }
        Ok(Self {
            length,
            pid: ((raw >> 1) & 0x03) as u8,
            no_ack: (raw & 1) != 0,
        })
    }
}

/// ESB link configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EsbConfig {
    /// Primary address (TX address or pipe 0 RX address).
    pub addr: EsbAddress,
    /// Dynamic or fixed payload length handling.
    pub payload_mode: PayloadMode,
    /// CRC width (`None`, `Crc8`, or `Crc16`).
    pub crc_mode: CrcMode,
    /// Air data rate (1 or 2 Mbit/s).
    pub rate: EsbDataRate,
    /// RF channel (`0..=125`, carrier = `2400 + rf_channel` MHz).
    pub rf_channel: u8,
}

impl EsbConfig {
    /// Validate RF channel and fixed payload length.
    pub fn validate(&self) -> Result<(), EsbError> {
        if self.rf_channel > MAX_RF_CHANNEL {
            return Err(EsbError::InvalidRfChannel);
        }
        if let PayloadMode::Fixed(n) = self.payload_mode {
            if n as usize > MAX_PAYLOAD_LEN {
                return Err(EsbError::InvalidPayloadLen);
            }
        }
        Ok(())
    }

    /// Centre frequency in MHz (`2400 + rf_channel`).
    #[inline]
    pub const fn rf_freq_mhz(&self) -> u16 {
        2400 + self.rf_channel as u16
    }

    /// Returns `true` when the configured channel lies in `2400..=2483 MHz`.
    #[inline]
    pub const fn esp32s3_supported(&self) -> bool {
        is_esp32s3_freq_supported(self.rf_freq_mhz())
    }
}

/// Decoded or prepared ESB frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EsbFrame {
    /// Matched RX pipe index (`0..6`, always `0` when built by TX).
    pub pipe: u8,
    /// On-air address.
    pub addr: EsbAddress,
    /// 9-bit Packet Control Field.
    pub pcf: EsbPcf,
    /// Payload storage; valid slice is `&payload[..payload_len as usize]`.
    pub payload: [u8; MAX_PAYLOAD_LEN],
    /// Valid byte count inside `payload`.
    pub payload_len: u8,
    /// Received or computed CRC (low 8 bits for `Crc8`, 16 bits for `Crc16`, `0` for `None`).
    pub crc: u16,
    /// CRC mode of this frame.
    pub crc_mode: CrcMode,
}

impl EsbFrame {
    /// Active payload slice.
    #[inline]
    pub fn payload(&self) -> &[u8] {
        &self.payload[..self.payload_len as usize]
    }
}

/// Cumulative RX counters for [`EsbRx`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EsbRxStats {
    /// Valid unique frames delivered.
    pub frames_ok: u32,
    /// Frames discarded as `(PID, CRC)` duplicates on the matching pipe.
    pub duplicates_dropped: u32,
    /// Frames rejected due to CRC mismatch.
    pub crc_errors: u32,
    /// Frames rejected due to invalid PCF/fixed length.
    pub length_errors: u32,
    /// Scans where no preamble + registered pipe address matched.
    pub sync_misses: u32,
}

#[derive(Clone, Copy, Debug)]
struct RxPipe {
    addr: EsbAddress,
    active: bool,
    last_pid: u8,
    last_crc: u16,
    has_last: bool,
}

impl RxPipe {
    const fn empty() -> Self {
        Self {
            addr: EsbAddress {
                bytes: [0; MAX_ADDR_LEN],
                len: 0,
            },
            active: false,
            last_pid: 0,
            last_crc: 0,
            has_last: false,
        }
    }
}

/// RX-only-by-default ESB packet receiver supporting up to 6 address pipes and PID+CRC dedup.
#[derive(Clone, Copy, Debug)]
pub struct EsbRx {
    payload_mode: PayloadMode,
    crc_mode: CrcMode,
    pipes: [RxPipe; MAX_RX_PIPES],
    stats: EsbRxStats,
}

impl EsbRx {
    /// Create a receiver pre-loaded with `cfg.addr` on pipe 0.
    pub fn new(cfg: EsbConfig) -> Self {
        let mut pipes = [RxPipe::empty(); MAX_RX_PIPES];
        pipes[0] = RxPipe {
            addr: cfg.addr,
            active: true,
            last_pid: 0,
            last_crc: 0,
            has_last: false,
        };
        Self {
            payload_mode: cfg.payload_mode,
            crc_mode: cfg.crc_mode,
            pipes,
            stats: EsbRxStats::default(),
        }
    }

    /// Register an additional address pipe (`1..6`), returning its pipe index.
    pub fn add_pipe(&mut self, addr: EsbAddress) -> Result<u8, EsbError> {
        for (i, pipe) in self.pipes.iter_mut().enumerate() {
            if !pipe.active {
                *pipe = RxPipe {
                    addr,
                    active: true,
                    last_pid: 0,
                    last_crc: 0,
                    has_last: false,
                };
                return Ok(i as u8);
            }
        }
        Err(EsbError::PipeTableFull)
    }

    /// Clear duplicate-detection state across all pipes.
    pub fn reset_dedup(&mut self) {
        for p in &mut self.pipes {
            p.has_last = false;
        }
    }

    /// Return accumulated receiver statistics.
    #[inline]
    pub const fn stats(&self) -> EsbRxStats {
        self.stats
    }

    /// Search a hard bitstream (`0` / `1` per byte) for a matching ESB preamble+address,
    /// validate PCF length and CRC, and apply per-pipe PID+CRC duplicate rejection.
    pub fn decode_bits(&mut self, bits: &[u8]) -> Result<EsbFrame, EsbError> {
        match self.scan_bits_once(bits) {
            Ok((frame, _)) => Ok(frame),
            Err(e) => Err(e),
        }
    }

    fn scan_bits_once(&mut self, bits: &[u8]) -> Result<(EsbFrame, usize), EsbError> {
        let mut last_err: Option<EsbError> = None;
        let min_len = 8 + MIN_ADDR_LEN * 8 + 9 + self.crc_mode.bit_len();
        if bits.len() < min_len {
            self.stats.sync_misses += 1;
            return Err(EsbError::Truncated);
        }

        for start in 0..=bits.len() - min_len {
            let mut matched_pipe: Option<usize> = None;
            for (p_idx, pipe) in self.pipes.iter().enumerate() {
                if !pipe.active {
                    continue;
                }
                let addr_bits = pipe.addr.len() * 8;
                if start + 8 + addr_bits + 9 + self.crc_mode.bit_len() > bits.len() {
                    continue;
                }
                // Check preamble (allow at most 1 bit flip in first 2 bits for settling margin).
                let pre = pipe.addr.preamble_byte();
                let mut pre_ok = true;
                for b in 2..8 {
                    let exp = (pre >> (7 - b)) & 1;
                    if (bits[start + b] & 1) != exp {
                        pre_ok = false;
                        break;
                    }
                }
                if !pre_ok {
                    continue;
                }
                // Exact match on address bits (MSByte-first, MSBit-first).
                let addr_start = start + 8;
                let mut addr_ok = true;
                for (byte_i, &exp_byte) in pipe.addr.as_on_air_msb().iter().enumerate() {
                    for bit_i in 0..8 {
                        let exp = (exp_byte >> (7 - bit_i)) & 1;
                        if (bits[addr_start + byte_i * 8 + bit_i] & 1) != exp {
                            addr_ok = false;
                            break;
                        }
                    }
                    if !addr_ok {
                        break;
                    }
                }
                if addr_ok {
                    matched_pipe = Some(p_idx);
                    break;
                }
            }

            let Some(p_idx) = matched_pipe else {
                continue;
            };
            let pipe_addr = self.pipes[p_idx].addr;
            let pcf_start = start + 8 + pipe_addr.len() * 8;
            let pcf_raw = read_bits_msb(&bits[pcf_start..pcf_start + 9]) as u16;
            let pcf = match EsbPcf::unpack9(pcf_raw) {
                Ok(p) => p,
                Err(e) => {
                    self.stats.length_errors += 1;
                    last_err = Some(e);
                    continue;
                }
            };
            let payload_len = match self.payload_mode {
                PayloadMode::Dynamic => pcf.length as usize,
                PayloadMode::Fixed(fixed_len) => {
                    if pcf.length != fixed_len {
                        self.stats.length_errors += 1;
                        last_err = Some(EsbError::InvalidPayloadLen);
                        continue;
                    }
                    fixed_len as usize
                }
            };
            let payload_start = pcf_start + 9;
            let crc_start = payload_start + payload_len * 8;
            let frame_end = crc_start + self.crc_mode.bit_len();
            if frame_end > bits.len() {
                last_err = Some(EsbError::Truncated);
                continue;
            }
            let mut payload = [0u8; MAX_PAYLOAD_LEN];
            for (i, dst) in payload[..payload_len].iter_mut().enumerate() {
                *dst = read_bits_msb(&bits[payload_start + i * 8..payload_start + (i + 1) * 8]) as u8;
            }
            let rx_crc = match self.crc_mode {
                CrcMode::None => 0u16,
                CrcMode::Crc8 => read_bits_msb(&bits[crc_start..crc_start + 8]) as u16,
                CrcMode::Crc16 => read_bits_msb(&bits[crc_start..crc_start + 16]) as u16,
            };
            let calc_crc = compute_frame_crc(
                self.crc_mode,
                &pipe_addr,
                pcf_raw,
                &payload[..payload_len],
            );
            if self.crc_mode != CrcMode::None && rx_crc != calc_crc {
                self.stats.crc_errors += 1;
                last_err = Some(EsbError::CrcMismatch);
                continue;
            }

            let pipe = &mut self.pipes[p_idx];
            if pipe.has_last && pipe.last_pid == pcf.pid && pipe.last_crc == rx_crc {
                self.stats.duplicates_dropped += 1;
                return Err(EsbError::DuplicatePacket);
            }
            pipe.has_last = true;
            pipe.last_pid = pcf.pid;
            pipe.last_crc = rx_crc;
            self.stats.frames_ok += 1;

            return Ok((
                EsbFrame {
                    pipe: p_idx as u8,
                    addr: pipe_addr,
                    pcf,
                    payload,
                    payload_len: payload_len as u8,
                    crc: rx_crc,
                    crc_mode: self.crc_mode,
                },
                frame_end,
            ));
        }

        if let Some(e) = last_err {
            Err(e)
        } else {
            self.stats.sync_misses += 1;
            Err(EsbError::NoSync)
        }
    }

    /// Demodulate an IQ burst across sub-symbol sampling phases and decode the best valid ESB frame.
    pub fn decode_iq(
        &mut self,
        iq: &[IqSample],
        gfsk: &GfskConfig,
    ) -> Result<(EsbFrame, DemodStats), EsbError> {
        let demod = GfskDemodulator::new(*gfsk);
        let sps = gfsk.samples_per_bit();
        let n_phases = ((sps * 2.0) as usize).clamp(4, 16);
        let mut bits = [0u8; MAX_FRAME_BITS + 64];
        let mut best_err = EsbError::NoSync;
        let saved_stats = self.stats;

        for p in 0..n_phases {
            let phase = (p as f32 + 0.5) * (sps / n_phases as f32);
            let stats = demod.demodulate_at_phase(iq, phase, &mut bits, None)?;
            // Try decoding without distorting cumulative stats on missed trial phases.
            let trial_stats_before = self.stats;
            match self.decode_bits(&bits[..stats.bits_written]) {
                Ok(frame) => {
                    self.stats = saved_stats;
                    self.stats.frames_ok += 1;
                    return Ok((frame, stats));
                }
                Err(EsbError::DuplicatePacket) => {
                    self.stats = saved_stats;
                    self.stats.duplicates_dropped += 1;
                    return Err(EsbError::DuplicatePacket);
                }
                Err(e) => {
                    // Only remember the highest-priority diagnostic error.
                    self.stats = trial_stats_before;
                    if matches!(e, EsbError::CrcMismatch | EsbError::InvalidPayloadLen)
                        || best_err == EsbError::NoSync
                    {
                        best_err = e;
                    }
                }
            }
        }
        // Record final failure once across the multi-phase search.
        match best_err {
            EsbError::CrcMismatch => self.stats.crc_errors += 1,
            EsbError::InvalidPayloadLen => self.stats.length_errors += 1,
            _ => self.stats.sync_misses += 1,
        }
        Err(best_err)
    }
}

/// Compute Nordic ESB `CRC-8` (poly `0x07`, init `0xFF`) over Address + 9-bit PCF + Payload.
pub fn crc8_esb(addr: &EsbAddress, pcf9: u16, payload: &[u8]) -> u8 {
    let mut crc: u8 = 0xFF;
    for &b in addr.as_on_air_msb() {
        crc = crc8_feed_byte(crc, b);
    }
    for shift in (0..9).rev() {
        crc = crc8_feed_bit(crc, ((pcf9 >> shift) & 1) as u8);
    }
    for &b in payload {
        crc = crc8_feed_byte(crc, b);
    }
    crc
}

/// Compute Nordic ESB `CRC-16` (poly `0x1021`, init `0xFFFF`) over Address + 9-bit PCF + Payload.
pub fn crc16_esb(addr: &EsbAddress, pcf9: u16, payload: &[u8]) -> u16 {
    let mut crc: u16 = 0xFFFF;
    for &b in addr.as_on_air_msb() {
        crc = crc16_feed_byte(crc, b);
    }
    for shift in (0..9).rev() {
        crc = crc16_feed_bit(crc, ((pcf9 >> shift) & 1) as u8);
    }
    for &b in payload {
        crc = crc16_feed_byte(crc, b);
    }
    crc
}

fn compute_frame_crc(mode: CrcMode, addr: &EsbAddress, pcf9: u16, payload: &[u8]) -> u16 {
    match mode {
        CrcMode::None => 0,
        CrcMode::Crc8 => crc8_esb(addr, pcf9, payload) as u16,
        CrcMode::Crc16 => crc16_esb(addr, pcf9, payload),
    }
}

#[inline]
fn crc8_feed_bit(mut crc: u8, bit: u8) -> u8 {
    let fb = ((crc >> 7) ^ (bit & 1)) != 0;
    crc <<= 1;
    if fb {
        crc ^= 0x07;
    }
    crc
}

#[inline]
fn crc8_feed_byte(mut crc: u8, byte: u8) -> u8 {
    for shift in (0..8).rev() {
        crc = crc8_feed_bit(crc, (byte >> shift) & 1);
    }
    crc
}

#[inline]
fn crc16_feed_bit(mut crc: u16, bit: u8) -> u16 {
    let fb = ((crc >> 15) as u8 ^ (bit & 1)) != 0;
    crc <<= 1;
    if fb {
        crc ^= 0x1021;
    }
    crc
}

#[inline]
fn crc16_feed_byte(mut crc: u16, byte: u8) -> u16 {
    for shift in (0..8).rev() {
        crc = crc16_feed_bit(crc, (byte >> shift) & 1);
    }
    crc
}

#[inline]
fn read_bits_msb(bits: &[u8]) -> u32 {
    let mut v = 0u32;
    for &b in bits {
        v = (v << 1) | (b as u32 & 1);
    }
    v
}

#[cfg(any(test, feature = "tx-lab"))]
fn write_bits_msb(out: &mut [u8], pos: &mut usize, val: u32, count: usize) {
    for shift in (0..count).rev() {
        out[*pos] = ((val >> shift) & 1) as u8;
        *pos += 1;
    }
}

/// Encode an ESB frame (preamble + address + 9-bit PCF + payload + CRC) into MSB-first bits.
#[cfg(any(test, feature = "tx-lab"))]
pub fn encode_frame_bits(
    frame: &EsbFrame,
    token: &TxPermitToken,
    out: &mut [u8; MAX_FRAME_BITS],
) -> Result<usize, EsbError> {
    let _ = token;
    if frame.payload_len as usize > MAX_PAYLOAD_LEN {
        return Err(EsbError::InvalidPayloadLen);
    }
    let mut pos = 0usize;
    write_bits_msb(out, &mut pos, frame.addr.preamble_byte() as u32, 8);
    for &b in frame.addr.as_on_air_msb() {
        write_bits_msb(out, &mut pos, b as u32, 8);
    }
    let pcf9 = frame.pcf.pack9();
    write_bits_msb(out, &mut pos, pcf9 as u32, 9);
    for &b in frame.payload() {
        write_bits_msb(out, &mut pos, b as u32, 8);
    }
    match frame.crc_mode {
        CrcMode::None => {}
        CrcMode::Crc8 => write_bits_msb(out, &mut pos, frame.crc as u32, 8),
        CrcMode::Crc16 => write_bits_msb(out, &mut pos, frame.crc as u32, 16),
    }
    Ok(pos)
}

/// Configuration for the lab-only [`EsbTx`] retry/backoff state machine.
#[cfg(any(test, feature = "tx-lab"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EsbTxConfig {
    /// Maximum automatic retransmissions after the initial attempt (`0..=15`).
    pub max_retries: u8,
    /// Backoff delay between retransmissions (microseconds).
    pub retry_delay_us: u32,
    /// Initial 2-bit PID (`0..=3`).
    pub pid_start: u8,
}

#[cfg(any(test, feature = "tx-lab"))]
impl Default for EsbTxConfig {
    fn default() -> Self {
        Self {
            max_retries: 3,
            retry_delay_us: 500,
            pid_start: 0,
        }
    }
}

/// State of the lab-only [`EsbTx`] retry/backoff state machine.
#[cfg(any(test, feature = "tx-lab"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EsbTxState {
    /// Ready to build a new packet.
    Idle,
    /// Waiting for an ACK matching `(pid, crc)` with backoff timer remaining.
    WaitAck {
        attempt: u8,
        remaining_backoff_us: u32,
        pid: u8,
        crc: u16,
    },
    /// Matching ACK received (with optional ACK payload).
    Acked {
        pid: u8,
        ack_payload: [u8; MAX_PAYLOAD_LEN],
        ack_len: u8,
    },
    /// Retransmission budget exhausted without receiving a valid ACK.
    MaxRetriesExceeded { attempts: u8, pid: u8 },
}

/// Lab-only ESB transmitter with ACK/ACK-payload framing and retry/backoff FSM.
///
/// Gated behind `#[cfg(any(test, feature = "tx-lab"))]` and requires [`TxPermitToken`].
#[cfg(any(test, feature = "tx-lab"))]
#[derive(Clone, Copy, Debug)]
pub struct EsbTx {
    esb: EsbConfig,
    tx_cfg: EsbTxConfig,
    next_pid: u8,
    state: EsbTxState,
    active_frame: Option<EsbFrame>,
}

#[cfg(any(test, feature = "tx-lab"))]
impl EsbTx {
    /// Create a new lab-only ESB transmitter.
    pub fn new(esb: EsbConfig, tx_cfg: EsbTxConfig) -> Result<Self, EsbError> {
        esb.validate()?;
        Ok(Self {
            esb,
            tx_cfg,
            next_pid: tx_cfg.pid_start & 0x03,
            state: EsbTxState::Idle,
            active_frame: None,
        })
    }

    /// Inspect current FSM state.
    #[inline]
    pub const fn state(&self) -> &EsbTxState {
        &self.state
    }

    fn construct_frame(
        &self,
        payload: &[u8],
        pid: u8,
        no_ack: bool,
        allow_empty_ack: bool,
    ) -> Result<EsbFrame, EsbError> {
        if payload.len() > MAX_PAYLOAD_LEN {
            return Err(EsbError::InvalidPayloadLen);
        }
        if let PayloadMode::Fixed(fixed_len) = self.esb.payload_mode {
            let empty_ack_ok = allow_empty_ack && payload.is_empty();
            if !empty_ack_ok && payload.len() != fixed_len as usize {
                return Err(EsbError::InvalidPayloadLen);
            }
        }
        let pcf = EsbPcf {
            length: payload.len() as u8,
            pid: pid & 0x03,
            no_ack,
        };
        let pcf9 = pcf.pack9();
        let crc = compute_frame_crc(self.esb.crc_mode, &self.esb.addr, pcf9, payload);
        let mut buf = [0u8; MAX_PAYLOAD_LEN];
        buf[..payload.len()].copy_from_slice(payload);
        Ok(EsbFrame {
            pipe: 0,
            addr: self.esb.addr,
            pcf,
            payload: buf,
            payload_len: payload.len() as u8,
            crc,
            crc_mode: self.esb.crc_mode,
        })
    }

    /// Start transmitting a new packet, advancing the 2-bit PID and entering `WaitAck`
    /// unless `no_ack` is `true`.
    ///
    /// Rejects calls while an earlier packet is still awaiting ACK (`EsbTxState::WaitAck`)
    /// or when `payload` length is invalid, without mutating `next_pid`.
    pub fn begin_tx(
        &mut self,
        payload: &[u8],
        no_ack: bool,
        token: &TxPermitToken,
    ) -> Result<EsbFrame, EsbError> {
        let _ = token;
        if matches!(self.state, EsbTxState::WaitAck { .. }) {
            return Err(EsbError::InvalidTxState);
        }
        let pid = self.next_pid;
        let frame = self.construct_frame(payload, pid, no_ack, false)?;
        self.next_pid = (self.next_pid + 1) & 0x03;
        self.active_frame = Some(frame);
        self.state = if no_ack {
            EsbTxState::Idle
        } else {
            EsbTxState::WaitAck {
                attempt: 0,
                remaining_backoff_us: self.tx_cfg.retry_delay_us,
                pid,
                crc: frame.crc,
            }
        };
        Ok(frame)
    }

    /// Build a new packet directly into MSB-first air bits.
    pub fn build_packet_bits(
        &mut self,
        payload: &[u8],
        no_ack: bool,
        token: &TxPermitToken,
        out_bits: &mut [u8; MAX_FRAME_BITS],
    ) -> Result<(usize, EsbFrame), EsbError> {
        let frame = self.begin_tx(payload, no_ack, token)?;
        let n = encode_frame_bits(&frame, token, out_bits)?;
        Ok((n, frame))
    }

    /// Build an empty ACK or ACK-with-payload matching a received packet's `pid`.
    ///
    /// Empty (`0`-byte) ACKs are always permitted even when `PayloadMode::Fixed(n > 0)` is active.
    pub fn build_ack_bits(
        &self,
        pid: u8,
        ack_payload: &[u8],
        token: &TxPermitToken,
        out_bits: &mut [u8; MAX_FRAME_BITS],
    ) -> Result<(usize, EsbFrame), EsbError> {
        let frame = self.construct_frame(ack_payload, pid & 0x03, false, true)?;
        let n = encode_frame_bits(&frame, token, out_bits)?;
        Ok((n, frame))
    }

    /// Encode the currently pending packet again with identical `pid` and `crc` for retransmission.
    pub fn current_retransmit_bits(
        &self,
        token: &TxPermitToken,
        out_bits: &mut [u8; MAX_FRAME_BITS],
    ) -> Result<usize, EsbError> {
        let frame = self.active_frame.ok_or(EsbError::InvalidTxState)?;
        encode_frame_bits(&frame, token, out_bits)
    }

    /// Handle an incoming ACK (or ACK-payload) frame while in `WaitAck`.
    pub fn on_ack_received(&mut self, ack: &EsbFrame) -> Result<(), EsbError> {
        let EsbTxState::WaitAck { pid, .. } = self.state else {
            return Err(EsbError::InvalidTxState);
        };
        if ack.addr != self.esb.addr || ack.pcf.pid != pid {
            return Err(EsbError::InvalidTxState);
        }
        self.state = EsbTxState::Acked {
            pid,
            ack_payload: ack.payload,
            ack_len: ack.payload_len,
        };
        self.active_frame = None;
        Ok(())
    }

    /// Advance the retry/backoff timer by `elapsed_us`.
    ///
    /// Returns `Ok(Some(frame))` when a retransmission should be sent, or `Ok(None)` while
    /// still backing off or after exhausting `max_retries`.
    pub fn on_timeout_tick(
        &mut self,
        elapsed_us: u32,
        token: &TxPermitToken,
    ) -> Result<Option<EsbFrame>, EsbError> {
        let _ = token;
        let EsbTxState::WaitAck {
            attempt,
            remaining_backoff_us,
            pid,
            crc,
        } = self.state
        else {
            return Err(EsbError::InvalidTxState);
        };
        if elapsed_us < remaining_backoff_us {
            self.state = EsbTxState::WaitAck {
                attempt,
                remaining_backoff_us: remaining_backoff_us - elapsed_us,
                pid,
                crc,
            };
            return Ok(None);
        }
        if attempt >= self.tx_cfg.max_retries {
            self.state = EsbTxState::MaxRetriesExceeded {
                attempts: attempt + 1,
                pid,
            };
            self.active_frame = None;
            return Ok(None);
        }
        let next_attempt = attempt + 1;
        self.state = EsbTxState::WaitAck {
            attempt: next_attempt,
            remaining_backoff_us: self.tx_cfg.retry_delay_us,
            pid,
            crc,
        };
        Ok(self.active_frame)
    }

    /// Build and GFSK-modulate a packet into `out_iq`.
    pub fn modulate_packet(
        &mut self,
        payload: &[u8],
        no_ack: bool,
        gfsk: &GfskConfig,
        token: &TxPermitToken,
        out_iq: &mut [IqSample],
    ) -> Result<(usize, EsbFrame), EsbError> {
        let mut bits = [0u8; MAX_FRAME_BITS];
        let (n_bits, frame) = self.build_packet_bits(payload, no_ack, token, &mut bits)?;
        let n_samp = crate::gfsk::modulate_bits(gfsk, &bits[..n_bits], token, out_iq)?;
        Ok((n_samp, frame))
    }

    /// Build and GFSK-modulate an ACK (or ACK-payload) frame into `out_iq`.
    pub fn modulate_ack(
        &self,
        pid: u8,
        ack_payload: &[u8],
        gfsk: &GfskConfig,
        token: &TxPermitToken,
        out_iq: &mut [IqSample],
    ) -> Result<(usize, EsbFrame), EsbError> {
        let mut bits = [0u8; MAX_FRAME_BITS];
        let (n_bits, frame) = self.build_ack_bits(pid, ack_payload, token, &mut bits)?;
        let n_samp = crate::gfsk::modulate_bits(gfsk, &bits[..n_bits], token, out_iq)?;
        Ok((n_samp, frame))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn address_byte_order_and_preamble() {
        let on_air = [0xE7u8, 0xE7, 0xE7, 0xE7, 0xE7];
        let a = EsbAddress::from_on_air_msb(&on_air).unwrap();
        assert_eq!(a.preamble_byte(), 0xAA);
        let reg_lsb = [0x11u8, 0x22, 0x33, 0x44];
        let b = EsbAddress::from_register_lsb(&reg_lsb).unwrap();
        assert_eq!(b.as_on_air_msb(), &[0x44, 0x33, 0x22, 0x11]);
        assert_eq!(b.preamble_byte(), 0x55);
        let mut roundtrip = [0u8; MAX_ADDR_LEN];
        assert_eq!(b.to_register_lsb(&mut roundtrip), 4);
        assert_eq!(&roundtrip[..4], &reg_lsb);
    }

    #[test]
    fn pcf_and_dedup_roundtrip() {
        let tok = TxPermitToken::for_lab();
        let addr = EsbAddress::from_on_air_msb(&[0xC2, 0xC2, 0xC2, 0xC2, 0xC2]).unwrap();
        let cfg = EsbConfig {
            addr,
            payload_mode: PayloadMode::Dynamic,
            crc_mode: CrcMode::Crc16,
            rate: EsbDataRate::Rate1Mbps,
            rf_channel: 40,
        };
        let mut tx = EsbTx::new(cfg, EsbTxConfig::default()).unwrap();
        let mut rx = EsbRx::new(cfg);
        let mut bits = [0u8; MAX_FRAME_BITS];
        let (n, f) = tx.build_packet_bits(b"HELLO", false, &tok, &mut bits).unwrap();
        let got = rx.decode_bits(&bits[..n]).unwrap();
        assert_eq!(got.payload(), b"HELLO");
        assert_eq!(got.pcf.pid, f.pcf.pid);
        assert_eq!(rx.decode_bits(&bits[..n]), Err(EsbError::DuplicatePacket));
    }
}
