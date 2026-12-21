//! Clean-room ANT / ANT+ framing, serial (`0xA4`) & OTA (`0xA6`/`0x78`) codecs, channel period
//! tracking, and ANT+ device profile decoders (Heart Rate, Bike Power, Speed & Cadence).
//!
//! No real ANT+ network key is hardcoded anywhere in this crate; callers must supply
//! [`AntNetworkKey`] explicitly. Default builds are strictly RX-only; encoders and modulators
//! are gated behind `#[cfg(any(test, feature = "tx-lab"))]`.

use crate::gfsk::{pack_bits_msb, DemodStats, GfskConfig, GfskDemodulator, GfskError};
use crate::{is_esp32s3_freq_supported, IqSample};
#[cfg(any(test, feature = "tx-lab"))]
use crate::gfsk::unpack_bytes_msb;
#[cfg(any(test, feature = "tx-lab"))]
use crate::TxPermitToken;

/// Default ANT+ RF channel index (`2400 + 57 = 2457 MHz`).
pub const ANT_PLUS_RF_CHANNEL: u8 = 57;
/// Default ANT+ RF carrier frequency in MHz.
pub const ANT_PLUS_FREQ_MHZ: u16 = 2457;
/// ANT serial message sync byte (`0xA4`).
pub const ANT_SERIAL_SYNC: u8 = 0xA4;
/// Primary ANT over-the-air sync byte (`0xA6`).
pub const ANT_OTA_SYNC: u8 = 0xA6;
/// Alternate ANT over-the-air sync byte (`0x78`).
pub const ANT_OTA_SYNC_ALT: u8 = 0x78;
/// ANT standard data payload length in bytes.
pub const ANT_PAYLOAD_LEN: usize = 8;
/// ANT channel period timer base frequency (`32,768 Hz`).
pub const ANT_BASE_TICK_HZ: u32 = 32_768;
/// Common ANT channel period for `4.00 Hz` (`8192` ticks = `250 ms`).
pub const PERIOD_4HZ_TICKS: u16 = 8192;
/// Common ANT channel period for `8.00 Hz` (`4096` ticks = `125 ms`).
pub const PERIOD_8HZ_TICKS: u16 = 4096;
/// ANT+ Heart Rate Monitor default period (`~4.06 Hz`).
pub const PERIOD_HR_TICKS: u16 = 8070;
/// ANT+ Bike Power default period (`~4.005 Hz`).
pub const PERIOD_BIKE_POWER_TICKS: u16 = 8182;
/// ANT+ Bike Speed & Cadence default period (`~4.05 Hz`).
pub const PERIOD_SPEED_CADENCE_TICKS: u16 = 8086;
/// Maximum serial payload bytes handled by [`AntSerialMsg`].
pub const MAX_SERIAL_DATA_LEN: usize = 32;
/// Maximum network key slots in [`AntRx`].
pub const MAX_NETWORK_SLOTS: usize = 4;
/// Total length of one ANT OTA frame in bytes (preamble + header + 8B payload + XOR + CRC-16).
pub const ANT_OTA_FRAME_BYTES: usize = 20;
/// Total length of one ANT OTA frame in bits.
pub const ANT_OTA_FRAME_BITS: usize = ANT_OTA_FRAME_BYTES * 8;
/// Maximum burst payload bytes reassembled inside [`AntRx`].
pub const MAX_BURST_BYTES: usize = 64;

/// ANT+ device type identifiers.
pub mod device_type {
    /// Heart Rate Monitor (`0x78`).
    pub const HEART_RATE: u8 = 0x78;
    /// Bike Power meter (`0x0B`).
    pub const BIKE_POWER: u8 = 0x0B;
    /// Combined Bike Speed and Cadence sensor (`0x79`).
    pub const BIKE_SPEED_CADENCE: u8 = 0x79;
}

/// ANT serial message IDs.
pub mod msg_id {
    /// Assign channel period (`0x43`).
    pub const CHANNEL_PERIOD: u8 = 0x43;
    /// Assign channel RF frequency (`0x45`).
    pub const CHANNEL_RF_FREQ: u8 = 0x45;
    /// Set network key (`0x46`).
    pub const NETWORK_KEY: u8 = 0x46;
    /// Broadcast data message (`0x4E`).
    pub const BROADCAST_DATA: u8 = 0x4E;
    /// Acknowledged data message (`0x4F`).
    pub const ACKNOWLEDGED_DATA: u8 = 0x4F;
    /// Burst transfer data message (`0x50`).
    pub const BURST_TRANSFER_DATA: u8 = 0x50;
}

/// Errors returned by ANT / ANT+ framing, checksum, and profile helpers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AntError {
    /// Serial or OTA sync byte was not found.
    NoSync,
    /// Input buffer is shorter than required for the frame.
    Truncated,
    /// XOR checksum mismatch.
    ChecksumMismatch,
    /// Over-the-air CRC-16 mismatch.
    CrcMismatch,
    /// Network key slot empty or network tag did not match configured slot.
    NetworkKeyMismatch,
    /// Network slot index out of range (`>= 4`).
    InvalidNetworkSlot,
    /// RF channel out of range (`> 125`).
    InvalidRfChannel,
    /// Invalid or unsupported ANT+ profile page.
    InvalidPage,
    /// Burst sequence out of order or exceeds buffer capacity.
    BurstError,
    /// Output buffer too small.
    BufferTooSmall,
    /// Underlying GFSK demodulator/modulator failure.
    Gfsk(GfskError),
}

impl From<GfskError> for AntError {
    fn from(e: GfskError) -> Self {
        Self::Gfsk(e)
    }
}

/// Caller-supplied 8-byte ANT network key.
///
/// Deliberately has no hardcoded real ANT+ secret key constant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AntNetworkKey([u8; 8]);

impl AntNetworkKey {
    /// Wrap a caller-supplied 8-byte key.
    #[inline]
    pub const fn new(bytes: [u8; 8]) -> Self {
        Self(bytes)
    }

    /// Borrow the raw key bytes.
    #[inline]
    pub const fn as_bytes(&self) -> &[u8; 8] {
        &self.0
    }

    /// Compute the 1-byte over-the-air network tag (FNV-1a fold over key bytes).
    pub const fn ota_tag(&self) -> u8 {
        let mut h: u8 = 0xA5;
        let mut i = 0;
        while i < 8 {
            h = (h ^ self.0[i]).wrapping_mul(0x1B);
            i += 1;
        }
        h
    }
}

/// ANT over-the-air frame kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AntFrameKind {
    /// One-way periodic broadcast data (`0x4E`).
    Broadcast = 0,
    /// Acknowledged data expecting link-layer ACK (`0x4F`).
    Acknowledged = 1,
    /// Multi-packet burst transfer (`0x50`).
    Burst = 2,
}

impl AntFrameKind {
    const fn from_bits(v: u8) -> Result<Self, AntError> {
        match v & 0x03 {
            0 => Ok(Self::Broadcast),
            1 => Ok(Self::Acknowledged),
            2 => Ok(Self::Burst),
            _ => Err(AntError::NoSync),
        }
    }
}

/// ANT channel configuration and period metadata.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AntChannelConfig {
    /// RF channel offset (`0..=125`; ANT+ default is `57` = `2457 MHz`).
    pub rf_channel: u8,
    /// Channel message period in `1/32768 s` ticks (e.g. `8192` = `4 Hz`, `4096` = `8 Hz`).
    pub period_ticks: u16,
    /// 16-bit device number.
    pub device_number: u16,
    /// ANT+ device type byte (e.g. `0x78` Heart Rate, `0x0B` Bike Power, `0x79` S&C).
    pub device_type: u8,
    /// Transmission type byte.
    pub transmission_type: u8,
    /// Configured network key slot index (`0..4`).
    pub network_slot: u8,
}

impl AntChannelConfig {
    /// Return a default ANT+ configuration on `2457 MHz` (channel `57`) for the given profile.
    pub const fn ant_plus(device_number: u16, device_type: u8, period_ticks: u16) -> Self {
        Self {
            rf_channel: ANT_PLUS_RF_CHANNEL,
            period_ticks,
            device_number,
            device_type,
            transmission_type: 0x01,
            network_slot: 0,
        }
    }

    /// Centre frequency in MHz (`2400 + rf_channel`).
    #[inline]
    pub const fn rf_freq_mhz(&self) -> u16 {
        2400 + self.rf_channel as u16
    }

    /// Returns `true` when the channel sits inside the ESP32-S3 2.4 GHz band (`2400..=2483 MHz`).
    #[inline]
    pub const fn esp32s3_supported(&self) -> bool {
        is_esp32s3_freq_supported(self.rf_freq_mhz())
    }

    /// Message rate in milli-Hertz (`1000 * 32768 / period_ticks`).
    pub const fn rate_mhz_hz(&self) -> u32 {
        if self.period_ticks == 0 {
            0
        } else {
            (ANT_BASE_TICK_HZ * 1000) / self.period_ticks as u32
        }
    }
}

/// Channel period tick tracker (`32,768 Hz` base clock) detecting missed intervals and drift.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AntPeriodTracker {
    period_ticks: u16,
    last_tick: Option<u32>,
    missed_events: u32,
    last_drift_ticks: i32,
}

impl AntPeriodTracker {
    /// Initialise a period tracker for `period_ticks` (`1/32768 s` units).
    pub const fn new(period_ticks: u16) -> Self {
        Self {
            period_ticks,
            last_tick: None,
            missed_events: 0,
            last_drift_ticks: 0,
        }
    }

    /// Record arrival of a message at `tick_32768`, returning estimated missed events since last RX.
    pub fn observe(&mut self, tick_32768: u32) -> u32 {
        let Some(prev) = self.last_tick else {
            self.last_tick = Some(tick_32768);
            return 0;
        };
        let dt = tick_32768.wrapping_sub(prev);
        self.last_tick = Some(tick_32768);
        if self.period_ticks == 0 {
            return 0;
        }
        let p = self.period_ticks as u32;
        let slots = (dt + p / 2) / p;
        let expected = slots * p;
        self.last_drift_ticks = dt as i32 - expected as i32;
        let missed = slots.saturating_sub(1);
        self.missed_events = self.missed_events.saturating_add(missed);
        missed
    }

    /// Predict the next expected message timestamp in `1/32768 s` ticks.
    pub fn next_expected_tick(&self) -> Option<u32> {
        self.last_tick.map(|t| t.wrapping_add(self.period_ticks as u32))
    }

    /// Total missed message slots observed.
    #[inline]
    pub const fn missed_events(&self) -> u32 {
        self.missed_events
    }

    /// Signed timing error relative to the nearest period boundary on the last observation.
    #[inline]
    pub const fn last_drift_ticks(&self) -> i32 {
        self.last_drift_ticks
    }
}

/// Decoded ANT serial message (`[0xA4, LEN, MSG_ID, DATA..., XOR]`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AntSerialMsg {
    /// Serial message ID (e.g. `0x4E` broadcast, `0x4F` acknowledged, `0x50` burst).
    pub msg_id: u8,
    /// Payload storage; valid slice is `&data[..len as usize]`.
    pub data: [u8; MAX_SERIAL_DATA_LEN],
    /// Valid byte count inside `data`.
    pub len: u8,
}

impl AntSerialMsg {
    /// Active payload bytes.
    #[inline]
    pub fn data(&self) -> &[u8] {
        &self.data[..self.len as usize]
    }
}

/// Compute XOR checksum over `bytes`.
#[inline]
pub fn xor_checksum(bytes: &[u8]) -> u8 {
    let mut c = 0u8;
    for &b in bytes {
        c ^= b;
    }
    c
}

/// Parse one ANT serial (`0xA4`) message from `bytes`, returning `(msg, bytes_consumed)`.
pub fn parse_serial_msg(bytes: &[u8]) -> Result<(AntSerialMsg, usize), AntError> {
    let Some(start) = bytes.iter().position(|&b| b == ANT_SERIAL_SYNC) else {
        return Err(AntError::NoSync);
    };
    let s = &bytes[start..];
    if s.len() < 4 {
        return Err(AntError::Truncated);
    }
    let len = s[1] as usize;
    if len > MAX_SERIAL_DATA_LEN {
        return Err(AntError::BufferTooSmall);
    }
    let total = 4 + len;
    if s.len() < total {
        return Err(AntError::Truncated);
    }
    let calc = xor_checksum(&s[..total - 1]);
    if calc != s[total - 1] {
        return Err(AntError::ChecksumMismatch);
    }
    let mut data = [0u8; MAX_SERIAL_DATA_LEN];
    data[..len].copy_from_slice(&s[3..3 + len]);
    Ok((
        AntSerialMsg {
            msg_id: s[2],
            data,
            len: len as u8,
        },
        start + total,
    ))
}

/// Encode an ANT serial (`0xA4`) message with trailing XOR checksum.
#[cfg(any(test, feature = "tx-lab"))]
pub fn encode_serial_msg(msg: &AntSerialMsg, out: &mut [u8]) -> Result<usize, AntError> {
    let len = msg.len as usize;
    if len > MAX_SERIAL_DATA_LEN {
        return Err(AntError::BufferTooSmall);
    }
    let total = 4 + len;
    if out.len() < total {
        return Err(AntError::BufferTooSmall);
    }
    out[0] = ANT_SERIAL_SYNC;
    out[1] = msg.len;
    out[2] = msg.msg_id;
    out[3..3 + len].copy_from_slice(&msg.data[..len]);
    out[total - 1] = xor_checksum(&out[..total - 1]);
    Ok(total)
}

/// Decoded ANT over-the-air packet (`0xA6` or `0x78` sync).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AntOtaFrame {
    /// Sync byte matched (`0xA6` or `0x78`).
    pub sync: u8,
    /// Frame kind (Broadcast, Acknowledged, or Burst).
    pub kind: AntFrameKind,
    /// Burst sequence index (`0..=31`).
    pub burst_seq: u8,
    /// `true` on the final packet of a burst transfer.
    pub burst_last: bool,
    /// RF channel carried in the frame header.
    pub rf_channel: u8,
    /// 1-byte tag derived from the caller's [`AntNetworkKey`].
    pub network_tag: u8,
    /// 16-bit ANT device number.
    pub device_number: u16,
    /// ANT+ device type byte.
    pub device_type: u8,
    /// Transmission type byte.
    pub transmission_type: u8,
    /// 8-byte ANT data payload.
    pub payload: [u8; ANT_PAYLOAD_LEN],
    /// XOR checksum over `sync..=payload[7]`.
    pub xor_checksum: u8,
    /// CRC-16-CCITT (`0x1021`, init `0xFFFF`) over `sync..=xor_checksum`.
    pub crc16: u16,
}

/// RX-only-by-default ANT / ANT+ receiver with network key slots, burst reassembly, and period tracking.
#[derive(Clone, Copy, Debug)]
pub struct AntRx {
    keys: [Option<AntNetworkKey>; MAX_NETWORK_SLOTS],
    tracker: AntPeriodTracker,
    burst_buf: [u8; MAX_BURST_BYTES],
    burst_len: usize,
    burst_expected_seq: u8,
    frames_ok: u32,
    checksum_errors: u32,
    crc_errors: u32,
}

impl AntRx {
    /// Create a new ANT receiver bound to the caller's channel period.
    pub const fn new(period_ticks: u16) -> Self {
        Self {
            keys: [None; MAX_NETWORK_SLOTS],
            tracker: AntPeriodTracker::new(period_ticks),
            burst_buf: [0u8; MAX_BURST_BYTES],
            burst_len: 0,
            burst_expected_seq: 0,
            frames_ok: 0,
            checksum_errors: 0,
            crc_errors: 0,
        }
    }

    /// Install a caller-supplied network key into slot `0..4`.
    pub fn set_network_key(&mut self, slot: u8, key: AntNetworkKey) -> Result<(), AntError> {
        let idx = slot as usize;
        if idx >= MAX_NETWORK_SLOTS {
            return Err(AntError::InvalidNetworkSlot);
        }
        self.keys[idx] = Some(key);
        Ok(())
    }

    /// Borrow the channel period tick tracker.
    #[inline]
    pub const fn tracker(&self) -> &AntPeriodTracker {
        &self.tracker
    }

    /// Update the period tick tracker with a received packet timestamp (`1/32768 s` units).
    #[inline]
    pub fn observe_tick(&mut self, tick_32768: u32) -> u32 {
        self.tracker.observe(tick_32768)
    }

    /// Return completed burst payload bytes when a burst finishes.
    pub fn completed_burst(&self) -> &[u8] {
        &self.burst_buf[..self.burst_len]
    }

    /// Decode an ANT OTA frame from a byte slice (starting at or containing `0xA6`/`0x78`).
    pub fn decode_ota_bytes(&mut self, bytes: &[u8]) -> Result<AntOtaFrame, AntError> {
        let mut last_err = AntError::NoSync;
        if bytes.len() < ANT_OTA_FRAME_BYTES - 1 {
            return Err(AntError::Truncated);
        }
        // Scan for sync byte (0xA6 or 0x78) allowing optional leading preamble byte.
        for start in 0..=bytes.len() - (ANT_OTA_FRAME_BYTES - 1) {
            let sync = bytes[start];
            if sync != ANT_OTA_SYNC && sync != ANT_OTA_SYNC_ALT {
                continue;
            }
            let raw = &bytes[start..start + (ANT_OTA_FRAME_BYTES - 1)];
            let kind = match AntFrameKind::from_bits(raw[1] >> 6) {
                Ok(k) => k,
                Err(_) => continue,
            };
            let burst_last = (raw[1] & 0x20) != 0;
            let burst_seq = raw[1] & 0x1F;
            let rf_channel = raw[2];
            if rf_channel > 125 {
                last_err = AntError::InvalidRfChannel;
                continue;
            }
            let calc_xor = xor_checksum(&raw[..16]);
            if calc_xor != raw[16] {
                self.checksum_errors += 1;
                last_err = AntError::ChecksumMismatch;
                continue;
            }
            let rx_crc = u16::from_be_bytes([raw[17], raw[18]]);
            let calc_crc = ant_crc16(&raw[..17]);
            if rx_crc != calc_crc {
                self.crc_errors += 1;
                last_err = AntError::CrcMismatch;
                continue;
            }
            let net_tag = raw[3];
            let key_ok = self.keys.iter().any(|slot| match slot {
                Some(k) => k.ota_tag() == net_tag,
                None => false,
            });
            if !key_ok {
                return Err(AntError::NetworkKeyMismatch);
            }
            let mut payload = [0u8; ANT_PAYLOAD_LEN];
            payload.copy_from_slice(&raw[8..16]);
            let frame = AntOtaFrame {
                sync,
                kind,
                burst_seq,
                burst_last,
                rf_channel,
                network_tag: net_tag,
                device_number: u16::from_le_bytes([raw[4], raw[5]]),
                device_type: raw[6],
                transmission_type: raw[7],
                payload,
                xor_checksum: raw[16],
                crc16: rx_crc,
            };
            if kind == AntFrameKind::Burst {
                self.ingest_burst(&frame)?;
            }
            self.frames_ok += 1;
            return Ok(frame);
        }
        Err(last_err)
    }

    fn ingest_burst(&mut self, frame: &AntOtaFrame) -> Result<(), AntError> {
        if frame.burst_seq == 0 {
            self.burst_len = 0;
            self.burst_expected_seq = 0;
        } else if frame.burst_seq != self.burst_expected_seq {
            self.burst_len = 0;
            self.burst_expected_seq = 0;
            return Err(AntError::BurstError);
        }
        if self.burst_len + ANT_PAYLOAD_LEN > MAX_BURST_BYTES {
            return Err(AntError::BurstError);
        }
        self.burst_buf[self.burst_len..self.burst_len + ANT_PAYLOAD_LEN]
            .copy_from_slice(&frame.payload);
        self.burst_len += ANT_PAYLOAD_LEN;
        self.burst_expected_seq = if frame.burst_last {
            0
        } else {
            frame.burst_seq.wrapping_add(1)
        };
        Ok(())
    }

    /// Decode an ANT OTA frame from a hard bitstream (`0` / `1` per byte).
    pub fn decode_ota_bits(&mut self, bits: &[u8]) -> Result<AntOtaFrame, AntError> {
        if bits.len() < ANT_OTA_FRAME_BITS - 8 {
            return Err(AntError::Truncated);
        }
        let mut bytes = [0u8; ANT_OTA_FRAME_BYTES + 4];
        for shift in 0..8 {
            if shift + (ANT_OTA_FRAME_BITS - 8) > bits.len() {
                break;
            }
            let n = pack_bits_msb(&bits[shift..], &mut bytes);
            match self.decode_ota_bytes(&bytes[..n]) {
                Ok(f) => return Ok(f),
                Err(AntError::NoSync) => continue,
                Err(e) => return Err(e),
            }
        }
        Err(AntError::NoSync)
    }

    /// Demodulate an IQ burst (`1 Mbit/s`, `±500 kHz` dev, `invert_q` supported) and decode one ANT frame.
    pub fn decode_ota_iq(
        &mut self,
        iq: &[IqSample],
        gfsk: &GfskConfig,
    ) -> Result<(AntOtaFrame, DemodStats), AntError> {
        let demod = GfskDemodulator::new(*gfsk);
        let sps = gfsk.samples_per_bit();
        let n_phases = ((sps * 2.0) as usize).clamp(4, 16);
        let mut bits = [0u8; ANT_OTA_FRAME_BITS + 32];
        let mut last_err = AntError::NoSync;

        for p in 0..n_phases {
            let phase = (p as f32 + 0.5) * (sps / n_phases as f32);
            let stats = demod.demodulate_at_phase(iq, phase, &mut bits, None)?;
            match self.decode_ota_bits(&bits[..stats.bits_written]) {
                Ok(frame) => return Ok((frame, stats)),
                Err(e) => {
                    if matches!(
                        e,
                        AntError::CrcMismatch
                            | AntError::ChecksumMismatch
                            | AntError::NetworkKeyMismatch
                    ) || last_err == AntError::NoSync
                    {
                        last_err = e;
                    }
                }
            }
        }
        Err(last_err)
    }

    /// Counters `(frames_ok, checksum_errors, crc_errors)`.
    #[inline]
    pub const fn counters(&self) -> (u32, u32, u32) {
        (self.frames_ok, self.checksum_errors, self.crc_errors)
    }
}

/// Encode an ANT OTA frame into bytes (`20` bytes incl. preamble), gated by [`TxPermitToken`].
#[cfg(any(test, feature = "tx-lab"))]
#[allow(clippy::too_many_arguments)]
pub fn encode_ota_bytes(
    sync: u8,
    kind: AntFrameKind,
    burst_seq: u8,
    burst_last: bool,
    cfg: &AntChannelConfig,
    key: &AntNetworkKey,
    payload: &[u8; ANT_PAYLOAD_LEN],
    token: &TxPermitToken,
    out: &mut [u8; ANT_OTA_FRAME_BYTES],
) -> Result<(), AntError> {
    let _ = token;
    if sync != ANT_OTA_SYNC && sync != ANT_OTA_SYNC_ALT {
        return Err(AntError::NoSync);
    }
    if cfg.rf_channel > 125 {
        return Err(AntError::InvalidRfChannel);
    }
    out[0] = if (sync & 0x80) != 0 { 0xAA } else { 0x55 };
    out[1] = sync;
    out[2] = ((kind as u8) << 6) | ((burst_last as u8) << 5) | (burst_seq & 0x1F);
    out[3] = cfg.rf_channel;
    out[4] = key.ota_tag();
    let dev = cfg.device_number.to_le_bytes();
    out[5] = dev[0];
    out[6] = dev[1];
    out[7] = cfg.device_type;
    out[8] = cfg.transmission_type;
    out[9..17].copy_from_slice(payload);
    out[17] = xor_checksum(&out[1..17]);
    let crc = ant_crc16(&out[1..18]);
    let cb = crc.to_be_bytes();
    out[18] = cb[0];
    out[19] = cb[1];
    Ok(())
}

/// Encode an ANT OTA frame into MSB-first bits (`160` bits).
#[cfg(any(test, feature = "tx-lab"))]
#[allow(clippy::too_many_arguments)]
pub fn encode_ota_bits(
    sync: u8,
    kind: AntFrameKind,
    burst_seq: u8,
    burst_last: bool,
    cfg: &AntChannelConfig,
    key: &AntNetworkKey,
    payload: &[u8; ANT_PAYLOAD_LEN],
    token: &TxPermitToken,
    out: &mut [u8; ANT_OTA_FRAME_BITS],
) -> Result<usize, AntError> {
    let mut bytes = [0u8; ANT_OTA_FRAME_BYTES];
    encode_ota_bytes(sync, kind, burst_seq, burst_last, cfg, key, payload, token, &mut bytes)?;
    Ok(unpack_bytes_msb(&bytes, out)?)
}

/// Encode and GFSK-modulate an ANT OTA frame into IQ samples.
#[cfg(any(test, feature = "tx-lab"))]
#[allow(clippy::too_many_arguments)]
pub fn modulate_ota(
    sync: u8,
    kind: AntFrameKind,
    burst_seq: u8,
    burst_last: bool,
    cfg: &AntChannelConfig,
    key: &AntNetworkKey,
    payload: &[u8; ANT_PAYLOAD_LEN],
    gfsk: &GfskConfig,
    token: &TxPermitToken,
    out_iq: &mut [IqSample],
) -> Result<usize, AntError> {
    let mut bits = [0u8; ANT_OTA_FRAME_BITS];
    let n_bits = encode_ota_bits(sync, kind, burst_seq, burst_last, cfg, key, payload, token, &mut bits)?;
    Ok(crate::gfsk::modulate_bits(gfsk, &bits[..n_bits], token, out_iq)?)
}

fn ant_crc16(bytes: &[u8]) -> u16 {
    let mut crc: u16 = 0xFFFF;
    for &b in bytes {
        crc ^= (b as u16) << 8;
        for _ in 0..8 {
            if (crc & 0x8000) != 0 {
                crc = (crc << 1) ^ 0x1021;
            } else {
                crc <<= 1;
            }
        }
    }
    crc
}

// ---------- ANT+ Device Profile Decoders ----------

/// Decoded ANT+ Heart Rate Monitor payload (`device_type = 0x78`), pages 0, 2, 3, and 4.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HeartRateData {
    /// Data page number (`0`, `2`, `3`, or `4`).
    pub page: u8,
    /// Page-change toggle bit (bit 7 of byte 0).
    pub page_change_toggle: bool,
    /// Latest heart beat event time (`1/1024 s` units, wraps at `65536`).
    pub beat_time_1024: u16,
    /// Rolling heart beat counter (wraps at `256`).
    pub beat_count: u8,
    /// Instantaneous computed heart rate (BPM).
    pub computed_bpm: u8,
    /// Page 2: manufacturer ID.
    pub manufacturer_id: Option<u8>,
    /// Page 2: upper 16 bits of serial number.
    pub serial_upper: Option<u16>,
    /// Page 3: hardware version.
    pub hw_version: Option<u8>,
    /// Page 3: software version.
    pub sw_version: Option<u8>,
    /// Page 3: model number.
    pub model_number: Option<u8>,
    /// Page 4: previous heart beat event time (`1/1024 s` units).
    pub prev_beat_time_1024: Option<u16>,
    /// Page 4: manufacturer-specific byte.
    pub manufacturer_specific: Option<u8>,
}

impl HeartRateData {
    /// Decode an 8-byte ANT+ Heart Rate payload (pages 0, 2, 3, 4).
    pub fn decode(data: &[u8; ANT_PAYLOAD_LEN]) -> Result<Self, AntError> {
        let page = data[0] & 0x7F;
        let toggle = (data[0] & 0x80) != 0;
        let beat_time_1024 = u16::from_le_bytes([data[4], data[5]]);
        let beat_count = data[6];
        let computed_bpm = data[7];
        let mut out = Self {
            page,
            page_change_toggle: toggle,
            beat_time_1024,
            beat_count,
            computed_bpm,
            manufacturer_id: None,
            serial_upper: None,
            hw_version: None,
            sw_version: None,
            model_number: None,
            prev_beat_time_1024: None,
            manufacturer_specific: None,
        };
        match page {
            0 => {}
            2 => {
                out.manufacturer_id = Some(data[1]);
                out.serial_upper = Some(u16::from_le_bytes([data[2], data[3]]));
            }
            3 => {
                out.hw_version = Some(data[1]);
                out.sw_version = Some(data[2]);
                out.model_number = Some(data[3]);
            }
            4 => {
                out.manufacturer_specific = Some(data[1]);
                out.prev_beat_time_1024 = Some(u16::from_le_bytes([data[2], data[3]]));
            }
            _ => return Err(AntError::InvalidPage),
        }
        Ok(out)
    }

    /// Compute average R-R interval in milliseconds between `prev` and `self`, handling rollover.
    pub fn rr_interval_ms(&self, prev: &Self) -> Option<u16> {
        let d_beats = self.beat_count.wrapping_sub(prev.beat_count) as u32;
        if d_beats == 0 {
            return None;
        }
        let dt_1024 = self.beat_time_1024.wrapping_sub(prev.beat_time_1024) as u32;
        let ms = (dt_1024 * 1000) / (d_beats * 1024);
        Some(ms.min(u16::MAX as u32) as u16)
    }

    /// Compute single-beat R-R interval from Page 4 (`beat_time - prev_beat_time`), in ms.
    pub fn page4_rr_ms(&self) -> Option<u16> {
        let prev = self.prev_beat_time_1024?;
        let dt = self.beat_time_1024.wrapping_sub(prev) as u32;
        Some(((dt * 1000) / 1024).min(u16::MAX as u32) as u16)
    }
}

/// Encode an ANT+ Heart Rate payload (pages 0, 2, 3, 4) for lab/test use.
#[cfg(any(test, feature = "tx-lab"))]
pub fn encode_hr_data(hr: &HeartRateData) -> Result<[u8; ANT_PAYLOAD_LEN], AntError> {
    let mut b = [0xFFu8; ANT_PAYLOAD_LEN];
    b[0] = (hr.page & 0x7F) | ((hr.page_change_toggle as u8) << 7);
    match hr.page {
        0 => {}
        2 => {
            b[1] = hr.manufacturer_id.unwrap_or(0);
            let s = hr.serial_upper.unwrap_or(0).to_le_bytes();
            b[2] = s[0];
            b[3] = s[1];
        }
        3 => {
            b[1] = hr.hw_version.unwrap_or(0);
            b[2] = hr.sw_version.unwrap_or(0);
            b[3] = hr.model_number.unwrap_or(0);
        }
        4 => {
            b[1] = hr.manufacturer_specific.unwrap_or(0);
            let p = hr.prev_beat_time_1024.unwrap_or(0).to_le_bytes();
            b[2] = p[0];
            b[3] = p[1];
        }
        _ => return Err(AntError::InvalidPage),
    }
    let bt = hr.beat_time_1024.to_le_bytes();
    b[4] = bt[0];
    b[5] = bt[1];
    b[6] = hr.beat_count;
    b[7] = hr.computed_bpm;
    Ok(b)
}

/// Decoded ANT+ Bike Power Standard Power-Only page `0x10` (`device_type = 0x0B`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BikePowerPage10 {
    /// Rolling power event counter (wraps at `256`).
    pub event_count: u8,
    /// Raw pedal power balance byte (`0xFF` = unused).
    pub pedal_power_raw: u8,
    /// Instantaneous cadence (RPM), `None` when raw value is `0xFF`.
    pub instantaneous_cadence_rpm: Option<u8>,
    /// Accumulated power in Watts (wraps at `65536`).
    pub accumulated_power_w: u16,
    /// Instantaneous power in Watts.
    pub instantaneous_power_w: u16,
}

impl BikePowerPage10 {
    /// Decode an 8-byte ANT+ Bike Power page `0x10` payload.
    pub fn decode(data: &[u8; ANT_PAYLOAD_LEN]) -> Result<Self, AntError> {
        if data[0] != 0x10 {
            return Err(AntError::InvalidPage);
        }
        Ok(Self {
            event_count: data[1],
            pedal_power_raw: data[2],
            instantaneous_cadence_rpm: if data[3] == 0xFF { None } else { Some(data[3]) },
            accumulated_power_w: u16::from_le_bytes([data[4], data[5]]),
            instantaneous_power_w: u16::from_le_bytes([data[6], data[7]]),
        })
    }

    /// Compute average power (W) over the events between `prev` and `self`, handling rollover.
    pub fn average_power_w(&self, prev: &Self) -> Option<u16> {
        let de = self.event_count.wrapping_sub(prev.event_count) as u32;
        if de == 0 {
            return None;
        }
        let dp = self.accumulated_power_w.wrapping_sub(prev.accumulated_power_w) as u32;
        Some((dp / de).min(u16::MAX as u32) as u16)
    }
}

/// Encode an ANT+ Bike Power page `0x10` payload for lab/test use.
#[cfg(any(test, feature = "tx-lab"))]
pub fn encode_bike_power_page10(p: &BikePowerPage10) -> [u8; ANT_PAYLOAD_LEN] {
    let acc = p.accumulated_power_w.to_le_bytes();
    let inst = p.instantaneous_power_w.to_le_bytes();
    [
        0x10,
        p.event_count,
        p.pedal_power_raw,
        p.instantaneous_cadence_rpm.unwrap_or(0xFF),
        acc[0],
        acc[1],
        inst[0],
        inst[1],
    ]
}

/// Decoded ANT+ combined Bike Speed & Cadence payload (`device_type = 0x79`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SpeedCadenceData {
    /// Cadence event time (`1/1024 s`, wraps at `65536`).
    pub cadence_event_time_1024: u16,
    /// Cumulative crank revolution count (wraps at `65536`).
    pub crank_rev_count: u16,
    /// Speed event time (`1/1024 s`, wraps at `65536`).
    pub speed_event_time_1024: u16,
    /// Cumulative wheel revolution count (wraps at `65536`).
    pub wheel_rev_count: u16,
}

/// Computed wheel speed and crank cadence deltas across two [`SpeedCadenceData`] samples.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SpeedCadenceCalc {
    /// Speed in `0.01 m/s` units (cm/s).
    pub speed_mps_x100: Option<u32>,
    /// Speed in `0.01 km/h` units.
    pub speed_kph_x100: Option<u32>,
    /// Cadence in `0.1 RPM` units.
    pub cadence_rpm_x10: Option<u32>,
    /// Wheel revolutions delta (rollover-safe).
    pub wheel_rev_delta: u16,
    /// Crank revolutions delta (rollover-safe).
    pub crank_rev_delta: u16,
}

impl SpeedCadenceData {
    /// Decode an 8-byte ANT+ Speed & Cadence payload.
    pub fn decode(data: &[u8; ANT_PAYLOAD_LEN]) -> Self {
        Self {
            cadence_event_time_1024: u16::from_le_bytes([data[0], data[1]]),
            crank_rev_count: u16::from_le_bytes([data[2], data[3]]),
            speed_event_time_1024: u16::from_le_bytes([data[4], data[5]]),
            wheel_rev_count: u16::from_le_bytes([data[6], data[7]]),
        }
    }

    /// Compute speed and cadence from two consecutive samples, safely handling 16-bit rollover.
    pub fn compute_deltas(&self, prev: &Self, wheel_circumference_mm: u32) -> SpeedCadenceCalc {
        let d_crank = self.crank_rev_count.wrapping_sub(prev.crank_rev_count);
        let dt_crank = self
            .cadence_event_time_1024
            .wrapping_sub(prev.cadence_event_time_1024) as u64;
        let cadence_rpm_x10 = if d_crank > 0 && dt_crank > 0 {
            Some(((d_crank as u64 * 60 * 1024 * 10) / dt_crank) as u32)
        } else {
            None
        };

        let d_wheel = self.wheel_rev_count.wrapping_sub(prev.wheel_rev_count);
        let dt_wheel = self
            .speed_event_time_1024
            .wrapping_sub(prev.speed_event_time_1024) as u64;
        let (speed_mps_x100, speed_kph_x100) = if d_wheel > 0 && dt_wheel > 0 {
            // (d_wheel * circ_mm / 1000) / (dt_wheel / 1024) * 100 = d_wheel * circ_mm * 1024 / (10 * dt_wheel)
            let mps_x100 = ((d_wheel as u64 * wheel_circumference_mm as u64 * 1024)
                / (10 * dt_wheel)) as u32;
            let kph_x100 = (mps_x100 as u64 * 36 / 10) as u32;
            (Some(mps_x100), Some(kph_x100))
        } else {
            (None, None)
        };

        SpeedCadenceCalc {
            speed_mps_x100,
            speed_kph_x100,
            cadence_rpm_x10,
            wheel_rev_delta: d_wheel,
            crank_rev_delta: d_crank,
        }
    }
}

/// Encode an ANT+ Speed & Cadence payload for lab/test use.
#[cfg(any(test, feature = "tx-lab"))]
pub fn encode_speed_cadence(sc: &SpeedCadenceData) -> [u8; ANT_PAYLOAD_LEN] {
    let ct = sc.cadence_event_time_1024.to_le_bytes();
    let cr = sc.crank_rev_count.to_le_bytes();
    let st = sc.speed_event_time_1024.to_le_bytes();
    let wr = sc.wheel_rev_count.to_le_bytes();
    [ct[0], ct[1], cr[0], cr[1], st[0], st[1], wr[0], wr[1]]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serial_msg_roundtrip() {
        let mut data = [0u8; MAX_SERIAL_DATA_LEN];
        data[..9].copy_from_slice(&[0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08]);
        let msg = AntSerialMsg {
            msg_id: msg_id::BROADCAST_DATA,
            data,
            len: 9,
        };
        let mut buf = [0u8; 20];
        let n = encode_serial_msg(&msg, &mut buf).unwrap();
        let (rx, consumed) = parse_serial_msg(&buf[..n]).unwrap();
        assert_eq!(consumed, n);
        assert_eq!(rx.msg_id, msg_id::BROADCAST_DATA);
        assert_eq!(rx.data(), msg.data());
    }

    #[test]
    fn speed_cadence_rollover() {
        let prev = SpeedCadenceData {
            cadence_event_time_1024: 65000,
            crank_rev_count: 65534,
            speed_event_time_1024: 65200,
            wheel_rev_count: 65533,
        };
        let cur = SpeedCadenceData {
            cadence_event_time_1024: 65000u16.wrapping_add(1024),
            crank_rev_count: 65534u16.wrapping_add(2),
            speed_event_time_1024: 65200u16.wrapping_add(1024),
            wheel_rev_count: 65533u16.wrapping_add(4),
        };
        let c = cur.compute_deltas(&prev, 2100);
        assert_eq!(c.crank_rev_delta, 2);
        assert_eq!(c.cadence_rpm_x10, Some(1200)); // 2 rev/s = 120.0 RPM
        assert_eq!(c.wheel_rev_delta, 4);
        assert_eq!(c.speed_mps_x100, Some(840)); // 4 * 2.1m / 1s = 8.40 m/s
    }
}
