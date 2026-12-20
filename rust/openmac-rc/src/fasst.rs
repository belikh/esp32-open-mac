//! Clean-room Futaba FASST 2.4 GHz GFSK (`100 kbps`, `±150 kHz`) codec and receiver.
//!
//! Supports both 7ch (`124`-bit single frame, `28`-channel hop table) and Multi 8ch+DG1+DG2
//! (`100`-bit split half-frames, `36`-channel hop table) modes with full 32-bit transmitter
//! ID and `CRC-16/CCITT` protection.

use crate::dsp::{
    crc16_ccitt, GfskConfig, GfskDemod, IqSample, IqView, RcChannels, RcError,
};
#[cfg(any(test, feature = "tx-lab"))]
use crate::dsp::{gfsk_modulate_bytes, TxPermitToken};

/// Nominal FASST bit rate (`100 kbps`).
pub const FASST_BIT_RATE_BPS: u32 = 100_000;
/// Nominal FASST frequency deviation (`±150 kHz`, within `±100–200 kHz`).
pub const FASST_DEVIATION_HZ: u32 = 150_000;
/// Hopping table length for 7ch mode.
pub const FASST_HOP_7CH: usize = 28;
/// Hopping table length for Multi 8ch mode.
pub const FASST_HOP_MULTI: usize = 36;
/// Clean-room 24-bit alternating preamble (`0x555555`).
pub const FASST_PREAMBLE: [u8; 3] = [0x55, 0x55, 0x55];
/// Clean-room 24-bit sync word (balanced 12 ones / 12 zeros).
pub const FASST_SYNC_WORD: u32 = 0xD3914B;
/// Sync word bit length.
pub const FASST_SYNC_BITS: u8 = 24;
/// Multi mode half-frame bit length (`100` bits packed into `13` bytes, 4 zero pad bits).
pub const FASST_MULTI_BITS: usize = 100;
pub const FASST_MULTI_BYTES: usize = 13;
/// 7ch mode full-frame bit length (`124` bits packed into `16` bytes, 4 zero pad bits).
pub const FASST_7CH_BITS: usize = 124;
pub const FASST_7CH_BYTES: usize = 16;

/// Operating mode for Futaba FASST frames.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FasstMode {
    SevenCh,
    Multi8Ch,
}

/// Decoded FASST packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FasstFrame {
    SevenCh {
        tx_id: u32,
        failsafe: bool,
        bind: bool,
        seq: u8,
        /// 7 channels normalised to `0..=2047` (10-bit resolution on air).
        channels: [u16; 7],
    },
    MultiHalf {
        tx_id: u32,
        /// `0` = CH1..4, `1` = CH5..8.
        half: u8,
        failsafe: bool,
        bind: bool,
        dg1: bool,
        dg2: bool,
        seq: u8,
        /// 4 high-resolution 11-bit channels (`0..=2047`).
        channels: [u16; 4],
    },
}

impl FasstFrame {
    /// Return the 32-bit transmitter ID contained in this frame.
    #[inline]
    pub const fn tx_id(&self) -> u32 {
        match *self {
            Self::SevenCh { tx_id, .. } | Self::MultiHalf { tx_id, .. } => tx_id,
        }
    }

    /// Return whether the failsafe flag is asserted.
    #[inline]
    pub const fn failsafe(&self) -> bool {
        match *self {
            Self::SevenCh { failsafe, .. } | Self::MultiHalf { failsafe, .. } => failsafe,
        }
    }
}

/// Metadata + decoded state returned by [`FasstReceiver::process_iq`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FasstRxReport {
    pub frame: FasstFrame,
    pub cfo_hz: i32,
    pub rssi_dbfs_x10: i16,
    pub snr_db_x10: i16,
    pub channels: RcChannels,
}

/// Derive a deterministic unique hop table inside `2403..=2475 MHz` (`2 MHz` grid).
fn generate_hop_slice<const N: usize>(tx_id: u32, salt: u32) -> [u8; N] {
    let mut state = tx_id ^ salt;
    if state == 0 {
        state = 0x51F7_A293;
    }
    let next_u32 = |s: &mut u32| -> u32 {
        *s = s.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        *s ^ (*s >> 16)
    };
    let mut pool = [0u8; 37];
    for (i, slot) in pool.iter_mut().enumerate() {
        *slot = (3 + i * 2) as u8; // 2403..=2475 MHz
    }
    for i in (1..pool.len()).rev() {
        let j = (next_u32(&mut state) as usize) % (i + 1);
        pool.swap(i, j);
    }
    let mut out = [0u8; N];
    out.copy_from_slice(&pool[..N]);
    out
}

/// Derive the 28-channel hopping table for FASST 7ch mode from `tx_id`.
pub fn generate_hop_table_7ch(tx_id: u32) -> [u8; FASST_HOP_7CH] {
    generate_hop_slice::<FASST_HOP_7CH>(tx_id, 0x7C10_28B5)
}

/// Derive the 36-channel hopping table for FASST Multi mode from `tx_id`.
pub fn generate_hop_table_multi(tx_id: u32) -> [u8; FASST_HOP_MULTI] {
    generate_hop_slice::<FASST_HOP_MULTI>(tx_id, 0x36A1_9E47)
}

/// Pack `count` bits of `val` MSB-first into `buf` starting at bit offset `bit_off`.
#[cfg(any(test, feature = "tx-lab"))]
#[inline]
fn write_bits_msb(buf: &mut [u8], bit_off: usize, count: usize, val: u32) {
    for i in 0..count {
        let bit = ((val >> (count - 1 - i)) & 1) as u8;
        let idx = bit_off + i;
        let byte_idx = idx / 8;
        let bit_idx = 7 - (idx % 8);
        if bit != 0 {
            buf[byte_idx] |= 1 << bit_idx;
        }
    }
}

/// Read `count` bits MSB-first from `buf` starting at bit offset `bit_off`.
#[inline]
fn read_bits_msb(buf: &[u8], bit_off: usize, count: usize) -> u32 {
    let mut val: u32 = 0;
    for i in 0..count {
        let idx = bit_off + i;
        let bit = (buf[idx / 8] >> (7 - (idx % 8))) & 1;
        val = (val << 1) | bit as u32;
    }
    val
}

/// Pack a FASST 7ch frame (`124` bits = `108`-bit body + `16`-bit CRC-16) into 16 bytes.
#[cfg(any(test, feature = "tx-lab"))]
pub fn encode_7ch_bytes(
    tx_id: u32,
    failsafe: bool,
    bind: bool,
    seq: u8,
    channels: &RcChannels,
    permit: &TxPermitToken,
) -> Result<[u8; FASST_7CH_BYTES], RcError> {
    permit.validate_ism_24()?;
    let mut buf = [0u8; FASST_7CH_BYTES];
    // Bits 0..32: tx_id
    write_bits_msb(&mut buf, 0, 32, tx_id);
    // Bits 32..38: flags (mode=0, failsafe, bind, seq[2:0])
    let flags = ((failsafe as u32) << 4) | ((bind as u32) << 3) | (seq as u32 & 0x07);
    write_bits_msb(&mut buf, 32, 6, flags);
    // Bits 38..108: 7 x 10-bit channels
    for ch_idx in 0..7usize {
        let v10 = RcChannels::to_10bit(channels.get(ch_idx));
        write_bits_msb(&mut buf, 38 + ch_idx * 10, 10, v10 as u32);
    }
    // CRC-16 over the first 14 bytes (covering all 108 body bits + 4 zero pad bits).
    let crc = crc16_ccitt(&buf[..14]);
    write_bits_msb(&mut buf, 108, 16, crc as u32);
    Ok(buf)
}

/// Pack a FASST Multi half-frame (`100` bits = `84`-bit body + `16`-bit CRC-16) into 13 bytes.
#[cfg(any(test, feature = "tx-lab"))]
pub fn encode_multi_half_bytes(
    tx_id: u32,
    half: u8,
    failsafe: bool,
    bind: bool,
    dg1: bool,
    dg2: bool,
    seq: u8,
    channels: &RcChannels,
    permit: &TxPermitToken,
) -> Result<[u8; FASST_MULTI_BYTES], RcError> {
    permit.validate_ism_24()?;
    let mut buf = [0u8; FASST_MULTI_BYTES];
    let h = (half & 1) as u32;
    // Bits 0..32: tx_id
    write_bits_msb(&mut buf, 0, 32, tx_id);
    // Bits 32..40: flags (mode=1, half, failsafe, bind, dg1, dg2, seq[1:0])
    let flags = (1 << 7)
        | (h << 6)
        | ((failsafe as u32) << 5)
        | ((bind as u32) << 4)
        | ((dg1 as u32) << 3)
        | ((dg2 as u32) << 2)
        | (seq as u32 & 0x03);
    write_bits_msb(&mut buf, 32, 8, flags);
    // Bits 40..84: 4 x 11-bit channels
    let base = (h as usize) * 4;
    for k in 0..4usize {
        let v11 = channels.get(base + k).min(2047);
        write_bits_msb(&mut buf, 40 + k * 11, 11, v11 as u32);
    }
    // CRC-16 over the first 11 bytes (84 body bits + 4 zero pad bits).
    let crc = crc16_ccitt(&buf[..11]);
    write_bits_msb(&mut buf, 84, 16, crc as u32);
    Ok(buf)
}

/// Decode a 16-byte FASST 7ch frame and verify its CRC-16.
pub fn decode_7ch_bytes(buf: &[u8; FASST_7CH_BYTES]) -> Result<FasstFrame, RcError> {
    // Reject trailing pad bits != 0 or wrong mode bit.
    if (buf[15] & 0x0F) != 0 {
        return Err(RcError::InvalidFrame);
    }
    let flags = read_bits_msb(buf, 32, 6);
    if (flags & 0x20) != 0 {
        return Err(RcError::InvalidFrame);
    }
    let mut crc_view = [0u8; 14];
    crc_view.copy_from_slice(&buf[..14]);
    // Mask off the top 4 bits of CRC stored in buf[13] low nibble before hashing.
    crc_view[13] &= 0xF0;
    let expected = crc16_ccitt(&crc_view);
    let got = read_bits_msb(buf, 108, 16) as u16;
    if expected != got {
        return Err(RcError::CrcMismatch);
    }
    let tx_id = read_bits_msb(buf, 0, 32);
    let failsafe = (flags & 0x10) != 0;
    let bind = (flags & 0x08) != 0;
    let seq = (flags & 0x07) as u8;
    let mut channels = [0u16; 7];
    for (i, slot) in channels.iter_mut().enumerate() {
        let v10 = read_bits_msb(buf, 38 + i * 10, 10) as u16;
        *slot = RcChannels::from_10bit(v10);
    }
    Ok(FasstFrame::SevenCh {
        tx_id,
        failsafe,
        bind,
        seq,
        channels,
    })
}

/// Decode a 13-byte FASST Multi half-frame and verify its CRC-16.
pub fn decode_multi_half_bytes(buf: &[u8; FASST_MULTI_BYTES]) -> Result<FasstFrame, RcError> {
    if (buf[12] & 0x0F) != 0 {
        return Err(RcError::InvalidFrame);
    }
    let flags = read_bits_msb(buf, 32, 8);
    if (flags & 0x80) == 0 {
        return Err(RcError::InvalidFrame);
    }
    let mut crc_view = [0u8; 11];
    crc_view.copy_from_slice(&buf[..11]);
    crc_view[10] &= 0xF0;
    let expected = crc16_ccitt(&crc_view);
    let got = read_bits_msb(buf, 84, 16) as u16;
    if expected != got {
        return Err(RcError::CrcMismatch);
    }
    let tx_id = read_bits_msb(buf, 0, 32);
    let half = ((flags >> 6) & 1) as u8;
    let failsafe = (flags & 0x20) != 0;
    let bind = (flags & 0x10) != 0;
    let dg1 = (flags & 0x08) != 0;
    let dg2 = (flags & 0x04) != 0;
    let seq = (flags & 0x03) as u8;
    let mut channels = [0u16; 4];
    for (i, slot) in channels.iter_mut().enumerate() {
        *slot = read_bits_msb(buf, 40 + i * 11, 11) as u16;
    }
    Ok(FasstFrame::MultiHalf {
        tx_id,
        half,
        failsafe,
        bind,
        dg1,
        dg2,
        seq,
        channels,
    })
}

/// Modulate a FASST frame payload (preamble + 24-bit sync + payload bytes) to GFSK IQ.
#[cfg(any(test, feature = "tx-lab"))]
pub fn modulate_frame_iq(
    payload: &[u8],
    sample_rate_hz: u32,
    amplitude: i16,
    invert_q: bool,
    permit: &TxPermitToken,
    out: &mut [IqSample],
) -> Result<usize, RcError> {
    permit.validate_ism_24()?;
    if payload.len() != FASST_7CH_BYTES && payload.len() != FASST_MULTI_BYTES {
        return Err(RcError::InvalidLength);
    }
    let mut tx = [0u8; 3 + 3 + FASST_7CH_BYTES];
    tx[..3].copy_from_slice(&FASST_PREAMBLE);
    tx[3] = (FASST_SYNC_WORD >> 16) as u8;
    tx[4] = (FASST_SYNC_WORD >> 8) as u8;
    tx[5] = FASST_SYNC_WORD as u8;
    let total_len = 6 + payload.len();
    tx[6..total_len].copy_from_slice(payload);
    let cfg = GfskConfig {
        sample_rate_hz,
        bit_rate_bps: FASST_BIT_RATE_BPS,
        deviation_hz: FASST_DEVIATION_HZ,
        invert_q,
    };
    gfsk_modulate_bytes(&tx[..total_len], &cfg, amplitude, 5, true, permit, out)
}

/// RX-only Futaba FASST receiver supporting 7ch and Multi 8ch+DG1+DG2 modes.
#[derive(Clone, Debug)]
pub struct FasstReceiver {
    pub mode: FasstMode,
    tx_id: Option<u32>,
    hop_7ch: [u8; FASST_HOP_7CH],
    hop_multi: [u8; FASST_HOP_MULTI],
    hop_index: usize,
    half_mask: u8,
    pub last_channels: RcChannels,
    pub frames_ok: u32,
    pub crc_errors: u32,
    pub last_rssi_dbfs_x10: i16,
    pub last_snr_db_x10: i16,
}

impl FasstReceiver {
    /// Construct a FASST receiver for `mode` (unbound until `tx_id` is supplied or received).
    pub const fn new(mode: FasstMode) -> Self {
        Self {
            mode,
            tx_id: None,
            hop_7ch: [0u8; FASST_HOP_7CH],
            hop_multi: [0u8; FASST_HOP_MULTI],
            hop_index: 0,
            half_mask: 0,
            last_channels: RcChannels::new(),
            frames_ok: 0,
            crc_errors: 0,
            last_rssi_dbfs_x10: -1000,
            last_snr_db_x10: -1000,
        }
    }

    /// Construct a FASST receiver bound to a known 32-bit `tx_id`.
    pub fn bound(mode: FasstMode, tx_id: u32) -> Self {
        Self {
            mode,
            tx_id: Some(tx_id),
            hop_7ch: generate_hop_table_7ch(tx_id),
            hop_multi: generate_hop_table_multi(tx_id),
            hop_index: 0,
            half_mask: 0,
            last_channels: RcChannels::new(),
            frames_ok: 0,
            crc_errors: 0,
            last_rssi_dbfs_x10: -1000,
            last_snr_db_x10: -1000,
        }
    }

    /// Bound transmitter ID, if known.
    #[inline]
    pub const fn tx_id(&self) -> Option<u32> {
        self.tx_id
    }

    /// Active hop table slice (`28` channels for 7ch, `36` channels for Multi).
    #[inline]
    pub fn hop_table(&self) -> &[u8] {
        match self.mode {
            FasstMode::SevenCh => &self.hop_7ch,
            FasstMode::Multi8Ch => &self.hop_multi,
        }
    }

    /// Advance hop index and return next RF channel (`2400 + ch` MHz).
    pub fn advance_channel(&mut self) -> u8 {
        let len = match self.mode {
            FasstMode::SevenCh => FASST_HOP_7CH,
            FasstMode::Multi8Ch => FASST_HOP_MULTI,
        };
        self.hop_index = (self.hop_index + 1) % len;
        self.hop_table()[self.hop_index]
    }

    /// Returns `true` when both Multi half-frames (CH1..4 and CH5..8) have been received.
    #[inline]
    pub const fn multi_complete(&self) -> bool {
        (self.half_mask & 0x03) == 0x03
    }

    /// Update receiver state with a decoded frame.
    pub fn apply_frame(&mut self, frame: FasstFrame) {
        let id = frame.tx_id();
        if self.tx_id.is_none() {
            self.tx_id = Some(id);
            self.hop_7ch = generate_hop_table_7ch(id);
            self.hop_multi = generate_hop_table_multi(id);
        }
        match frame {
            FasstFrame::SevenCh { failsafe, channels, .. } => {
                self.mode = FasstMode::SevenCh;
                self.last_channels.failsafe = failsafe;
                self.last_channels.frame_lost = false;
                for (i, &v) in channels.iter().enumerate() {
                    self.last_channels.set(i, v);
                }
                self.frames_ok = self.frames_ok.saturating_add(1);
            }
            FasstFrame::MultiHalf {
                half,
                failsafe,
                dg1,
                dg2,
                channels,
                ..
            } => {
                self.mode = FasstMode::Multi8Ch;
                self.last_channels.failsafe = failsafe;
                self.last_channels.frame_lost = false;
                self.last_channels.digital = (dg1 as u8) | ((dg2 as u8) << 1);
                let base = (half as usize & 1) * 4;
                for (i, &v) in channels.iter().enumerate() {
                    self.last_channels.set(base + i, v);
                }
                self.half_mask |= 1 << (half & 1);
                self.frames_ok = self.frames_ok.saturating_add(1);
            }
        }
    }

    /// Scan and decode a FASST frame from an IQ buffer (`>= 200 kS/s`, auto-decimating `16 MS/s`).
    pub fn process_iq(
        &mut self,
        samples: &[IqSample],
        sample_rate_hz: u32,
        invert_q: bool,
    ) -> Result<FasstRxReport, RcError> {
        // Target ~1-2 MS/s so sps stays in a crisp 10..20 range.
        let decim = if sample_rate_hz >= 8_000_000 {
            (sample_rate_hz / 2_000_000) as usize
        } else if sample_rate_hz >= 4_000_000 {
            2
        } else {
            1
        };
        let cfg = GfskConfig {
            sample_rate_hz,
            bit_rate_bps: FASST_BIT_RATE_BPS,
            deviation_hz: FASST_DEVIATION_HZ,
            invert_q,
        }
        .decimated(decim);
        let demod = GfskDemod::new(cfg)?;
        let view = IqView::new(samples, decim, invert_q);
        let expected_id = self.tx_id;

        let try_7ch = || -> Option<(crate::dsp::GfskPacketMeta, FasstFrame)> {
            let mut buf = [0u8; FASST_7CH_BYTES];
            let mut decoded: Option<FasstFrame> = None;
            let meta = demod.find_and_read(
                &view,
                FASST_SYNC_WORD,
                FASST_SYNC_BITS,
                1,
                true,
                &mut buf,
                |bytes| {
                    let mut f7 = [0u8; FASST_7CH_BYTES];
                    f7.copy_from_slice(bytes);
                    if let Ok(fr) = decode_7ch_bytes(&f7) {
                        if expected_id.is_none() || expected_id == Some(fr.tx_id()) {
                            decoded = Some(fr);
                            return true;
                        }
                    }
                    let mut fm = [0u8; FASST_MULTI_BYTES];
                    fm.copy_from_slice(&bytes[..FASST_MULTI_BYTES]);
                    if let Ok(fr) = decode_multi_half_bytes(&fm) {
                        if expected_id.is_none() || expected_id == Some(fr.tx_id()) {
                            decoded = Some(fr);
                            return true;
                        }
                    }
                    false
                },
            );
            Some((meta?, decoded?))
        };

        let try_multi = || -> Option<(crate::dsp::GfskPacketMeta, FasstFrame)> {
            let mut buf = [0u8; FASST_MULTI_BYTES];
            let mut decoded: Option<FasstFrame> = None;
            let meta = demod.find_and_read(
                &view,
                FASST_SYNC_WORD,
                FASST_SYNC_BITS,
                1,
                true,
                &mut buf,
                |bytes| {
                    let mut fm = [0u8; FASST_MULTI_BYTES];
                    fm.copy_from_slice(bytes);
                    if let Ok(fr) = decode_multi_half_bytes(&fm) {
                        if expected_id.is_none() || expected_id == Some(fr.tx_id()) {
                            decoded = Some(fr);
                            return true;
                        }
                    }
                    false
                },
            );
            Some((meta?, decoded?))
        };

        let found = match self.mode {
            FasstMode::Multi8Ch => try_multi().or_else(try_7ch),
            FasstMode::SevenCh => try_7ch().or_else(try_multi),
        };

        match found {
            Some((m, fr)) => {
                self.last_rssi_dbfs_x10 = m.rssi_dbfs_x10;
                self.last_snr_db_x10 = m.snr_db_x10;
                self.apply_frame(fr);
                Ok(FasstRxReport {
                    frame: fr,
                    cfo_hz: m.cfo_hz,
                    rssi_dbfs_x10: m.rssi_dbfs_x10,
                    snr_db_x10: m.snr_db_x10,
                    channels: self.last_channels,
                })
            }
            None => {
                self.crc_errors = self.crc_errors.saturating_add(1);
                Err(RcError::SyncNotFound)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hop_tables_7ch_and_multi() {
        let h7 = generate_hop_table_7ch(0x1357_9BDF);
        let hm = generate_hop_table_multi(0x1357_9BDF);
        for (i, &c) in h7.iter().enumerate() {
            assert!((3..=75).contains(&c));
            assert!(!h7[i + 1..].contains(&c));
        }
        for (i, &c) in hm.iter().enumerate() {
            assert!((3..=75).contains(&c));
            assert!(!hm[i + 1..].contains(&c));
        }
    }

    #[test]
    fn encode_decode_7ch_and_multi_bug_free() {
        // Notice in encode_7ch_bytes CRC covers buf[..14] with buf[13] low nibble zeroed!
        let permit = TxPermitToken::issue_lab_permit(true, true, true, 2440).unwrap();
        let ch = RcChannels::from_slice(&[0, 512, 1024, 1536, 2047, 777, 1333, 250], false);
        let b7 = encode_7ch_bytes(0xCAFE_BABE, true, false, 5, &ch, &permit).unwrap();
        let f7 = decode_7ch_bytes(&b7).unwrap();
        assert_eq!(f7.tx_id(), 0xCAFE_BABE);
        assert!(f7.failsafe());

        let m0 = encode_multi_half_bytes(0x1122_3344, 0, false, false, true, false, 1, &ch, &permit).unwrap();
        let m1 = encode_multi_half_bytes(0x1122_3344, 1, false, false, false, true, 2, &ch, &permit).unwrap();
        let mut rx = FasstReceiver::new(FasstMode::Multi8Ch);
        rx.apply_frame(decode_multi_half_bytes(&m0).unwrap());
        rx.apply_frame(decode_multi_half_bytes(&m1).unwrap());
        assert!(rx.multi_complete());
        assert_eq!(&rx.last_channels.values[..8], &ch.values[..8]);
        assert_eq!(rx.last_channels.digital, 0b10);
    }
}
