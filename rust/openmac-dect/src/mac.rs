//! DECT MAC `A-field` demultiplexing (`TA`/`Q1`/`BA`/`Q2`), `RFPI` parser, and `P32` slot scanner.

use crate::band::{DectBand, DectBandError};
use crate::gfsk::DectGfskConfig;
use crate::tdma::{
    decode_p32_slot_bits, decode_p32_slot_iq, BFieldMode, DectDirection, P32Slot, BITS_PER_SLOT,
    SLOTS_PER_FRAME,
};
use crate::IqSample;

/// Errors returned by MAC parsing or frame scanning.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MacError {
    /// Invalid band/carrier selection.
    Band(DectBandError),
    /// Frame slice does not contain at least one full slot.
    FrameTooShort,
    /// `A-field` channel type does not match the requested parser.
    UnexpectedChannel,
}

impl From<DectBandError> for MacError {
    fn from(e: DectBandError) -> Self {
        Self::Band(e)
    }
}

/// Logical channel carried in the `A-field` tail.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LogicalChannel {
    /// `Q` channel — static system information.
    Q,
    /// `N` channel — identities information (`RFPI`).
    N,
    /// `P` channel — paging information.
    P,
    /// `M` channel — MAC control.
    M,
    /// `C` channel — C-plane higher-layer signalling.
    C,
    /// `E` channel — escape/reserved.
    E,
}

/// 3-bit `TA` field inside the `A-field` header (ETSI EN 300 175-3 Section 7.1.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TaChannel {
    /// `000`: `C_T` packet 0.
    CPlane0 = 0,
    /// `001`: `C_T` packet 1.
    CPlane1 = 1,
    /// `010`: `N_T` identities (`RFPI`).
    IdentitiesN = 2,
    /// `011`: `N_T` identities on first FP slot of frame.
    IdentitiesNFirst = 3,
    /// `100`: `Q_T` static system info.
    SystemInfoQ = 4,
    /// `101`: `E_T` escape.
    EscapeE = 5,
    /// `110`: `M_T` MAC control.
    MacControlM = 6,
    /// `111`: `P_T` paging tail.
    PagingP = 7,
}

impl TaChannel {
    /// Decode from the 3-bit `TA` value (`0..=7`).
    pub const fn from_bits(v: u8) -> Self {
        match v & 0x07 {
            0 => Self::CPlane0,
            1 => Self::CPlane1,
            2 => Self::IdentitiesN,
            3 => Self::IdentitiesNFirst,
            4 => Self::SystemInfoQ,
            5 => Self::EscapeE,
            6 => Self::MacControlM,
            _ => Self::PagingP,
        }
    }

    /// Map `TA` to its high-level logical channel (`Q`, `N`, `P`, `M`, `C`, or `E`).
    pub const fn logical_channel(self) -> LogicalChannel {
        match self {
            Self::CPlane0 | Self::CPlane1 => LogicalChannel::C,
            Self::IdentitiesN | Self::IdentitiesNFirst => LogicalChannel::N,
            Self::SystemInfoQ => LogicalChannel::Q,
            Self::EscapeE => LogicalChannel::E,
            Self::MacControlM => LogicalChannel::M,
            Self::PagingP => LogicalChannel::P,
        }
    }
}

/// Decoded 8-bit `A-field` header (`TA[2:0] | Q1 | BA[2:0] | Q2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AFieldHeader {
    /// Tail identification field (`3` bits).
    pub ta: TaChannel,
    /// `Q1` broadcast status bit.
    pub q1: bool,
    /// `B-field` identification (`3` bits).
    pub ba: u8,
    /// `Q2` broadcast status bit.
    pub q2: bool,
    /// Raw packed header byte.
    pub raw: u8,
}

impl AFieldHeader {
    /// Unpack an 8-bit `A-field` header byte.
    #[inline]
    pub const fn decode(raw: u8) -> Self {
        Self {
            ta: TaChannel::from_bits((raw >> 5) & 0x07),
            q1: (raw & 0x10) != 0,
            ba: (raw >> 1) & 0x07,
            q2: (raw & 0x01) != 0,
            raw,
        }
    }

    /// Pack into an 8-bit `A-field` header byte.
    #[inline]
    pub const fn encode(&self) -> u8 {
        ((self.ta as u8) << 5)
            | ((self.q1 as u8) << 4)
            | ((self.ba & 0x07) << 1)
            | (self.q2 as u8)
    }

    /// Return the logical channel (`Q`/`N`/`P`/`M`/`C`/`E`).
    #[inline]
    pub const fn logical_channel(&self) -> LogicalChannel {
        self.ta.logical_channel()
    }
}

/// `RFPI` Access Rights Class (`ARC`, 3 bits).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RfpiClass {
    /// Class A (`000`): 16-bit EMC, 17-bit FPN, 3-bit RPN.
    ClassA,
    /// Class B (`001`): 16-bit EIC, 13-bit FPN, 7-bit RPN.
    ClassB,
    /// Class C (`010`): 16-bit POC, 12-bit FPN, 8-bit RPN.
    ClassC,
    /// Class D (`011`): 16-bit GOP, 12-bit FPN, 8-bit RPN.
    ClassD,
    /// Class E (`100`): 16-bit FIL, 12-bit FPN, 8-bit RPN.
    ClassE,
    /// Reserved `ARC` values (`101..=111`).
    Reserved(u8),
}

/// Parsed 40-bit `N_T` identities tail (`E` bit + 39-bit `RFPI`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rfpi {
    /// `E` bit indicating secondary RFP presence.
    pub e_bit: bool,
    /// Access Rights Class decoded from 3-bit `ARC`.
    pub class: RfpiClass,
    /// 16-bit Access Rights Identifier prefix (`EMC`/`EIC`/`POC`/`GOP`/`FIL`).
    pub ari_prefix: u16,
    /// Fixed Part Number (`FPN`, width depends on class).
    pub fpn: u32,
    /// Radio Fixed Part Number (`RPN`, 3/7/8 bits depending on class).
    pub rpn: u8,
    /// Raw 40-bit tail bytes.
    pub raw: [u8; 5],
}

impl Rfpi {
    /// Parse a 40-bit `N_T` tail into an [`Rfpi`].
    pub const fn parse(tail: &[u8; 5]) -> Self {
        let raw_u40 = ((tail[0] as u64) << 32)
            | ((tail[1] as u64) << 24)
            | ((tail[2] as u64) << 16)
            | ((tail[3] as u64) << 8)
            | (tail[4] as u64);
        let e_bit = ((raw_u40 >> 39) & 1) != 0;
        let arc = ((raw_u40 >> 36) & 0x07) as u8;
        let ari_prefix = ((raw_u40 >> 20) & 0xFFFF) as u16;
        let (class, fpn, rpn) = match arc {
            0 => (
                RfpiClass::ClassA,
                ((raw_u40 >> 3) & 0x1_FFFF) as u32,
                (raw_u40 & 0x07) as u8,
            ),
            1 => (
                RfpiClass::ClassB,
                ((raw_u40 >> 7) & 0x1FFF) as u32,
                (raw_u40 & 0x7F) as u8,
            ),
            2 => (
                RfpiClass::ClassC,
                ((raw_u40 >> 8) & 0x0FFF) as u32,
                (raw_u40 & 0xFF) as u8,
            ),
            3 => (
                RfpiClass::ClassD,
                ((raw_u40 >> 8) & 0x0FFF) as u32,
                (raw_u40 & 0xFF) as u8,
            ),
            4 => (
                RfpiClass::ClassE,
                ((raw_u40 >> 8) & 0x0FFF) as u32,
                (raw_u40 & 0xFF) as u8,
            ),
            r => (
                RfpiClass::Reserved(r),
                ((raw_u40 >> 8) & 0x0FFF) as u32,
                (raw_u40 & 0xFF) as u8,
            ),
        };
        Self {
            e_bit,
            class,
            ari_prefix,
            fpn,
            rpn,
            raw: *tail,
        }
    }

    /// Encode an [`Rfpi`] into a 40-bit `N_T` tail for lab/test use.
    #[cfg(any(test, feature = "tx-lab"))]
    pub const fn encode(
        e_bit: bool,
        class: RfpiClass,
        ari_prefix: u16,
        fpn: u32,
        rpn: u8,
    ) -> [u8; 5] {
        let arc: u64 = match class {
            RfpiClass::ClassA => 0,
            RfpiClass::ClassB => 1,
            RfpiClass::ClassC => 2,
            RfpiClass::ClassD => 3,
            RfpiClass::ClassE => 4,
            RfpiClass::Reserved(r) => (r & 0x07) as u64,
        };
        let body: u64 = match class {
            RfpiClass::ClassA => ((fpn as u64 & 0x1_FFFF) << 3) | (rpn as u64 & 0x07),
            RfpiClass::ClassB => ((fpn as u64 & 0x1FFF) << 7) | (rpn as u64 & 0x7F),
            _ => ((fpn as u64 & 0x0FFF) << 8) | (rpn as u64 & 0xFF),
        };
        let v = ((e_bit as u64) << 39) | (arc << 36) | ((ari_prefix as u64) << 20) | body;
        [
            ((v >> 32) & 0xFF) as u8,
            ((v >> 24) & 0xFF) as u8,
            ((v >> 16) & 0xFF) as u8,
            ((v >> 8) & 0xFF) as u8,
            (v & 0xFF) as u8,
        ]
    }
}

/// Decoded `Q_T` static system information tail.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SystemInfoQ {
    /// 4-bit `Q_H` header selecting which system info block is carried.
    pub q_head: u8,
    /// Raw 40-bit `Q_T` tail bytes.
    pub raw: [u8; 5],
}

/// Decoded `P_T` paging tail.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PagingP {
    /// Extend flag (bit 7 of byte 0).
    pub extend_flag: bool,
    /// 3-bit length indicator (bits 6..4 of byte 0).
    pub length_ind: u8,
    /// Remaining 4 paging payload bytes (including low nibble of byte 0 in `raw[0]`).
    pub raw: [u8; 5],
}

/// Decoded `M_T` MAC control tail.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MacControlM {
    /// 4-bit MAC control command identifier (high nibble of byte 0).
    pub command: u8,
    /// 4-byte command parameters.
    pub params: [u8; 4],
}

/// Decoded `C_T` C-plane signalling tail.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CPlaneC {
    /// Packet toggle sequence number (`0` or `1`).
    pub packet_seq: u8,
    /// 5-byte C-plane payload.
    pub data: [u8; 5],
}

/// Demultiplexed `A-field` tail message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AFieldMessage {
    /// `Q` channel system information.
    SystemInfo(SystemInfoQ),
    /// `N` channel `RFPI` identity.
    Identity(Rfpi),
    /// `P` channel paging message.
    Paging(PagingP),
    /// `M` channel MAC control.
    MacControl(MacControlM),
    /// `C` channel C-plane signalling.
    CPlane(CPlaneC),
    /// `E` channel escape raw bytes.
    Escape([u8; 5]),
}

/// Demux a decoded [`P32Slot`]'s `A-field` into its header and typed tail message.
pub fn demux_a_field(slot: &P32Slot) -> (AFieldHeader, AFieldMessage) {
    let hdr = AFieldHeader::decode(slot.a_header);
    let msg = match hdr.ta {
        TaChannel::SystemInfoQ => AFieldMessage::SystemInfo(SystemInfoQ {
            q_head: slot.a_tail[0] >> 4,
            raw: slot.a_tail,
        }),
        TaChannel::IdentitiesN | TaChannel::IdentitiesNFirst => {
            AFieldMessage::Identity(Rfpi::parse(&slot.a_tail))
        }
        TaChannel::PagingP => AFieldMessage::Paging(PagingP {
            extend_flag: (slot.a_tail[0] & 0x80) != 0,
            length_ind: (slot.a_tail[0] >> 4) & 0x07,
            raw: slot.a_tail,
        }),
        TaChannel::MacControlM => AFieldMessage::MacControl(MacControlM {
            command: slot.a_tail[0] >> 4,
            params: [slot.a_tail[1], slot.a_tail[2], slot.a_tail[3], slot.a_tail[4]],
        }),
        TaChannel::CPlane0 => AFieldMessage::CPlane(CPlaneC {
            packet_seq: 0,
            data: slot.a_tail,
        }),
        TaChannel::CPlane1 => AFieldMessage::CPlane(CPlaneC {
            packet_seq: 1,
            data: slot.a_tail,
        }),
        TaChannel::EscapeE => AFieldMessage::Escape(slot.a_tail),
    };
    (hdr, msg)
}

/// Per-slot entry produced by [`P32SlotScanner`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SlotScanEntry {
    /// `true` when a valid RFP or PP sync word was detected in this slot.
    pub active: bool,
    /// Slot index (`0..24`).
    pub slot_index: u8,
    /// Detected direction when active.
    pub direction: Option<DectDirection>,
    /// Demuxed `A-field` logical channel when active.
    pub channel: Option<LogicalChannel>,
    /// Decoded `RFPI` when the slot carries an `N_T` tail with valid `R-CRC`.
    pub rfpi: Option<Rfpi>,
    /// `A-field` `R-CRC-16` pass flag.
    pub a_crc_ok: bool,
    /// `B-field` `X-CRC-4` pass flag.
    pub x_crc_ok: bool,
    /// `Z-field` collision-check pass flag.
    pub z_ok: bool,
    /// Estimated post-discriminator SNR (`0.1 dB` units; `0` for bit-only scan).
    pub snr_db_x10: i16,
}

impl SlotScanEntry {
    const fn inactive(slot_index: u8) -> Self {
        Self {
            active: false,
            slot_index,
            direction: None,
            channel: None,
            rfpi: None,
            a_crc_ok: false,
            x_crc_ok: false,
            z_ok: false,
            snr_db_x10: 0,
        }
    }
}

/// Aggregate CRC and occupancy statistics for one scanned `10 ms` frame.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FrameScanStats {
    /// Carrier index within `band`.
    pub carrier_idx: u8,
    /// Carrier centre frequency (kHz).
    pub carrier_freq_khz: u32,
    /// Number of slots examined (`0..=24`).
    pub slots_scanned: u8,
    /// Number of slots where sync matched.
    pub active_slots: u8,
    /// Slots passing `A-field` `R-CRC-16`.
    pub r_crc_ok: u8,
    /// Active slots failing `A-field` `R-CRC-16`.
    pub r_crc_fail: u8,
    /// Active slots passing `B-field` `X-CRC-4`.
    pub x_crc_ok: u8,
    /// Active slots failing `B-field` `X-CRC-4`.
    pub x_crc_fail: u8,
    /// Active slots failing `Z-field` collision check.
    pub z_fail: u8,
}

/// Result of scanning one `10 ms` DECT frame on a single carrier.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct P32FrameScan {
    /// Summary statistics and carrier identity.
    pub stats: FrameScanStats,
    /// Per-slot occupancy and CRC status across all 24 slots.
    pub slots: [SlotScanEntry; SLOTS_PER_FRAME],
}

/// `P32` multi-slot TDMA frame scanner returning active carrier/slot maps and CRC statistics.
#[derive(Clone, Copy, Debug)]
pub struct P32SlotScanner {
    b_mode: BFieldMode,
    max_sync_hamming: u8,
}

impl P32SlotScanner {
    /// Create a scanner using `b_mode` and maximum sync word Hamming tolerance.
    pub const fn new(b_mode: BFieldMode, max_sync_hamming: u8) -> Self {
        Self {
            b_mode,
            max_sync_hamming,
        }
    }

    /// Scan up to 24 full slots from a hard bitstream (`480` bits per slot).
    pub fn scan_frame_bits(
        &self,
        band: &DectBand,
        carrier_idx: u8,
        frame_bits: &[u8],
    ) -> Result<P32FrameScan, MacError> {
        let freq_khz = band.carrier_freq_khz(carrier_idx)?;
        if frame_bits.len() < BITS_PER_SLOT {
            return Err(MacError::FrameTooShort);
        }
        let mut slots = [SlotScanEntry::inactive(0); SLOTS_PER_FRAME];
        let mut stats = FrameScanStats {
            carrier_idx,
            carrier_freq_khz: freq_khz,
            ..FrameScanStats::default()
        };

        let n_slots = (frame_bits.len() / BITS_PER_SLOT).min(SLOTS_PER_FRAME);
        for (i, entry) in slots.iter_mut().enumerate() {
            *entry = SlotScanEntry::inactive(i as u8);
            if i >= n_slots {
                continue;
            }
            stats.slots_scanned += 1;
            let start = i * BITS_PER_SLOT;
            let slice = &frame_bits[start..start + BITS_PER_SLOT];
            if let Ok(slot) = decode_p32_slot_bits(slice, i as u8, self.b_mode, self.max_sync_hamming)
            {
                record_slot(entry, &mut stats, &slot, 0);
            }
        }
        Ok(P32FrameScan { stats, slots })
    }

    /// Scan up to 24 full slots from a `10 ms` complex baseband IQ capture (`invert_q` supported).
    pub fn scan_frame_iq(
        &self,
        band: &DectBand,
        carrier_idx: u8,
        frame_iq: &[IqSample],
        gfsk: &DectGfskConfig,
    ) -> Result<P32FrameScan, MacError> {
        let freq_khz = band.carrier_freq_khz(carrier_idx)?;
        let samples_per_slot = ((BITS_PER_SLOT as f32) * gfsk.samples_per_bit() + 0.5) as usize;
        if frame_iq.len() < samples_per_slot {
            return Err(MacError::FrameTooShort);
        }
        let mut slots = [SlotScanEntry::inactive(0); SLOTS_PER_FRAME];
        let mut stats = FrameScanStats {
            carrier_idx,
            carrier_freq_khz: freq_khz,
            ..FrameScanStats::default()
        };

        let sps = gfsk.samples_per_bit();
        for (i, entry) in slots.iter_mut().enumerate() {
            *entry = SlotScanEntry::inactive(i as u8);
            let start = ((i * BITS_PER_SLOT) as f32 * sps) as usize;
            let end = (((i + 1) * BITS_PER_SLOT) as f32 * sps + 0.5) as usize;
            if start >= frame_iq.len() || end > frame_iq.len() {
                continue;
            }
            stats.slots_scanned += 1;
            let slice = &frame_iq[start..end];
            if let Ok((slot, dstats)) = decode_p32_slot_iq(slice, gfsk, i as u8, self.b_mode) {
                if slot.sync_hamming <= self.max_sync_hamming {
                    record_slot(entry, &mut stats, &slot, dstats.snr_db_x10);
                }
            }
        }
        Ok(P32FrameScan { stats, slots })
    }
}

fn record_slot(
    entry: &mut SlotScanEntry,
    stats: &mut FrameScanStats,
    slot: &P32Slot,
    snr_db_x10: i16,
) {
    let (hdr, msg) = demux_a_field(slot);
    entry.active = true;
    entry.direction = Some(slot.direction);
    entry.channel = Some(hdr.logical_channel());
    entry.a_crc_ok = slot.a_crc_ok;
    entry.x_crc_ok = slot.x_crc_ok;
    entry.z_ok = slot.z_ok;
    entry.snr_db_x10 = snr_db_x10;
    if slot.a_crc_ok {
        stats.r_crc_ok += 1;
        if let AFieldMessage::Identity(rfpi) = msg {
            entry.rfpi = Some(rfpi);
        }
    } else {
        stats.r_crc_fail += 1;
    }
    if slot.x_crc_ok {
        stats.x_crc_ok += 1;
    } else {
        stats.x_crc_fail += 1;
    }
    if !slot.z_ok {
        stats.z_fail += 1;
    }
    stats.active_slots += 1;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfpi_classes_roundtrip() {
        let a = Rfpi::encode(true, RfpiClass::ClassA, 0x1234, 0x15555, 5);
        let pa = Rfpi::parse(&a);
        assert!(pa.e_bit);
        assert_eq!(pa.class, RfpiClass::ClassA);
        assert_eq!(pa.ari_prefix, 0x1234);
        assert_eq!(pa.fpn, 0x15555);
        assert_eq!(pa.rpn, 5);

        let b = Rfpi::encode(false, RfpiClass::ClassB, 0xABCD, 0x1234, 0x55);
        let pb = Rfpi::parse(&b);
        assert!(!pb.e_bit);
        assert_eq!(pb.class, RfpiClass::ClassB);
        assert_eq!(pb.ari_prefix, 0xABCD);
        assert_eq!(pb.fpn, 0x1234);
        assert_eq!(pb.rpn, 0x55);

        let c = Rfpi::encode(false, RfpiClass::ClassC, 0x4321, 0x0ABC, 0x99);
        let pc = Rfpi::parse(&c);
        assert_eq!(pc.class, RfpiClass::ClassC);
        assert_eq!(pc.fpn, 0x0ABC);
        assert_eq!(pc.rpn, 0x99);
    }
}
