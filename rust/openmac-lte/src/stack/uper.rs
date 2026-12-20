//! Bit-level ASN.1 UPER reader/writer and 3GPP TS 36.331 RRC/SIB codecs.
//!
//! `RrcConnectionRequest` matches the exact 48-bit TS 36.331 `UL-CCCH-Message`
//! wire layout. The remaining SIB and RRC messages use a compact clean-room UPER
//! encoding preserving the 3GPP TS 36.331 information elements and value bounds.

use crate::stack::traits::{CipherAlgo, IntegrityAlgo, PlmnId};
use crate::{LteError, LteResult};

/// Maximum PLMNs carried in a `SIB1` `cellAccessRelatedInfo`.
pub const MAX_PLMN_LIST: usize = 6;
/// Maximum embedded NAS PDU size inside RRC containers.
pub const MAX_NAS_CONTAINER_LEN: usize = 256;

/// Unaligned bit-level writer targeting a caller-supplied byte slice.
pub struct BitWriter<'a> {
    buf: &'a mut [u8],
    bit_pos: usize,
}

impl<'a> BitWriter<'a> {
    pub fn new(buf: &'a mut [u8]) -> Self {
        Self { buf, bit_pos: 0 }
    }

    #[inline]
    pub const fn bit_len(&self) -> usize {
        self.bit_pos
    }

    #[inline]
    pub const fn byte_len(&self) -> usize {
        self.bit_pos.div_ceil(8)
    }

    pub fn write_bit(&mut self, bit: bool) -> LteResult<()> {
        let byte_idx = self.bit_pos / 8;
        if byte_idx >= self.buf.len() {
            return Err(LteError::BufferTooSmall);
        }
        let shift = 7 - (self.bit_pos % 8);
        if self.bit_pos % 8 == 0 {
            self.buf[byte_idx] = 0;
        }
        if bit {
            self.buf[byte_idx] |= 1 << shift;
        }
        self.bit_pos += 1;
        Ok(())
    }

    pub fn write_bool(&mut self, value: bool) -> LteResult<()> {
        self.write_bit(value)
    }

    /// Writes the least-significant `nbits` (`0..=64`) of `value`, MSB first.
    pub fn write_bits(&mut self, value: u64, nbits: usize) -> LteResult<()> {
        if nbits > 64 {
            return Err(LteError::InvalidArg);
        }
        for i in (0..nbits).rev() {
            self.write_bit(((value >> i) & 1) != 0)?;
        }
        Ok(())
    }

    /// Writes an ASN.1 UPER constrained whole number (`min..=max`).
    pub fn write_constrained_uint(&mut self, value: u32, min: u32, max: u32) -> LteResult<()> {
        if min > max || value < min || value > max {
            return Err(LteError::InvalidArg);
        }
        let range = (max as u64) - (min as u64) + 1;
        if range == 1 {
            return Ok(());
        }
        let bits = bits_for_range(range);
        self.write_bits((value - min) as u64, bits)
    }

    /// Writes an ASN.1 UPER length determinant (`0..=16383`, ITU-T X.691 §11.9).
    pub fn write_length_determinant(&mut self, len: usize) -> LteResult<()> {
        if len < 128 {
            self.write_bits(len as u64, 8)
        } else if len < 16_384 {
            self.write_bit(true)?;
            self.write_bit(false)?;
            self.write_bits(len as u64, 14)
        } else {
            Err(LteError::Unsupported)
        }
    }

    /// Writes a length-prefixed OCTET STRING (unaligned bits, per UPER).
    pub fn write_octet_string(&mut self, data: &[u8]) -> LteResult<()> {
        self.write_length_determinant(data.len())?;
        for &b in data {
            self.write_bits(b as u64, 8)?;
        }
        Ok(())
    }

    /// Zero-pads up to the next octet boundary.
    pub fn align_to_byte(&mut self) -> LteResult<()> {
        while !self.bit_pos.is_multiple_of(8) {
            self.write_bit(false)?;
        }
        Ok(())
    }

    /// Zero-pads the trailing partial byte and returns the encoded byte length.
    pub fn finish(&mut self) -> LteResult<usize> {
        self.align_to_byte()?;
        Ok(self.bit_pos / 8)
    }
}

/// Unaligned bit-level reader borrowing an encoded byte slice.
pub struct BitReader<'a> {
    buf: &'a [u8],
    bit_pos: usize,
}

impl<'a> BitReader<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Self { buf, bit_pos: 0 }
    }

    #[inline]
    pub const fn bit_pos(&self) -> usize {
        self.bit_pos
    }

    #[inline]
    pub const fn remaining_bits(&self) -> usize {
        self.buf.len().saturating_mul(8).saturating_sub(self.bit_pos)
    }

    pub fn read_bit(&mut self) -> LteResult<bool> {
        let byte_idx = self.bit_pos / 8;
        if byte_idx >= self.buf.len() {
            return Err(LteError::BufferTooShort);
        }
        let shift = 7 - (self.bit_pos % 8);
        let bit = ((self.buf[byte_idx] >> shift) & 1) != 0;
        self.bit_pos += 1;
        Ok(bit)
    }

    pub fn read_bool(&mut self) -> LteResult<bool> {
        self.read_bit()
    }

    /// Reads `nbits` (`0..=64`) MSB first.
    pub fn read_bits(&mut self, nbits: usize) -> LteResult<u64> {
        if nbits > 64 {
            return Err(LteError::InvalidArg);
        }
        if self.remaining_bits() < nbits {
            return Err(LteError::BufferTooShort);
        }
        let mut out = 0u64;
        for _ in 0..nbits {
            out = (out << 1) | (self.read_bit()? as u64);
        }
        Ok(out)
    }

    /// Reads an ASN.1 UPER constrained whole number (`min..=max`).
    pub fn read_constrained_uint(&mut self, min: u32, max: u32) -> LteResult<u32> {
        if min > max {
            return Err(LteError::InvalidArg);
        }
        let range = (max as u64) - (min as u64) + 1;
        if range == 1 {
            return Ok(min);
        }
        let bits = bits_for_range(range);
        let offset = self.read_bits(bits)?;
        if offset >= range {
            return Err(LteError::ParseError);
        }
        Ok(min + (offset as u32))
    }

    /// Reads an ASN.1 UPER length determinant (`0..=16383`).
    pub fn read_length_determinant(&mut self) -> LteResult<usize> {
        let first = self.read_bit()?;
        if !first {
            Ok(self.read_bits(7)? as usize)
        } else {
            let second = self.read_bit()?;
            if second {
                return Err(LteError::Unsupported);
            }
            Ok(self.read_bits(14)? as usize)
        }
    }

    /// Reads a length-prefixed OCTET STRING into `out`, returning byte length.
    pub fn read_octet_string(&mut self, out: &mut [u8]) -> LteResult<usize> {
        let len = self.read_length_determinant()?;
        if len > out.len() {
            return Err(LteError::BufferTooSmall);
        }
        for slot in out.iter_mut().take(len) {
            *slot = self.read_bits(8)? as u8;
        }
        Ok(len)
    }
}

#[inline]
const fn bits_for_range(range: u64) -> usize {
    if range <= 1 {
        0
    } else {
        (u64::BITS - (range - 1).leading_zeros()) as usize
    }
}

/// `SIB1` `si-WindowLength` enumerated values (TS 36.331 §6.3.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum SiWindowLength {
    Ms1 = 0,
    Ms2 = 1,
    Ms5 = 2,
    Ms10 = 3,
    Ms15 = 4,
    Ms20 = 5,
    Ms40 = 6,
}

impl SiWindowLength {
    pub const fn to_ms(self) -> u16 {
        match self {
            Self::Ms1 => 1,
            Self::Ms2 => 2,
            Self::Ms5 => 5,
            Self::Ms10 => 10,
            Self::Ms15 => 15,
            Self::Ms20 => 20,
            Self::Ms40 => 40,
        }
    }

    pub const fn from_ms(ms: u16) -> Option<Self> {
        match ms {
            1 => Some(Self::Ms1),
            2 => Some(Self::Ms2),
            5 => Some(Self::Ms5),
            10 => Some(Self::Ms10),
            15 => Some(Self::Ms15),
            20 => Some(Self::Ms20),
            40 => Some(Self::Ms40),
            _ => None,
        }
    }

    const fn from_idx(idx: u32) -> LteResult<Self> {
        match idx {
            0 => Ok(Self::Ms1),
            1 => Ok(Self::Ms2),
            2 => Ok(Self::Ms5),
            3 => Ok(Self::Ms10),
            4 => Ok(Self::Ms15),
            5 => Ok(Self::Ms20),
            6 => Ok(Self::Ms40),
            _ => Err(LteError::ParseError),
        }
    }
}

/// `SIB1` `si-Periodicity` enumerated values in radio frames (TS 36.331 §6.3.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum SiPeriodicity {
    Rf8 = 0,
    Rf16 = 1,
    Rf32 = 2,
    Rf64 = 3,
    Rf128 = 4,
    Rf256 = 5,
    Rf512 = 6,
}

impl SiPeriodicity {
    pub const fn to_rf(self) -> u16 {
        match self {
            Self::Rf8 => 8,
            Self::Rf16 => 16,
            Self::Rf32 => 32,
            Self::Rf64 => 64,
            Self::Rf128 => 128,
            Self::Rf256 => 256,
            Self::Rf512 => 512,
        }
    }

    pub const fn from_rf(rf: u16) -> Option<Self> {
        match rf {
            8 => Some(Self::Rf8),
            16 => Some(Self::Rf16),
            32 => Some(Self::Rf32),
            64 => Some(Self::Rf64),
            128 => Some(Self::Rf128),
            256 => Some(Self::Rf256),
            512 => Some(Self::Rf512),
            _ => None,
        }
    }

    const fn from_idx(idx: u32) -> LteResult<Self> {
        match idx {
            0 => Ok(Self::Rf8),
            1 => Ok(Self::Rf16),
            2 => Ok(Self::Rf32),
            3 => Ok(Self::Rf64),
            4 => Ok(Self::Rf128),
            5 => Ok(Self::Rf256),
            6 => Ok(Self::Rf512),
            _ => Err(LteError::ParseError),
        }
    }
}

/// Single entry in `SIB1` `plmn-IdentityList`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PlmnIdentityInfo {
    pub plmn: PlmnId,
    pub cell_reserved_for_operator_use: bool,
}

/// `SystemInformationBlockType1` (3GPP TS 36.331 §6.3.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sib1 {
    pub plmn_list: [PlmnIdentityInfo; MAX_PLMN_LIST],
    pub plmn_count: u8,
    pub tac: u16,
    /// 28-bit E-UTRAN cell identity (`0..=0x0FFF_FFFF`).
    pub cell_id: u32,
    pub cell_barred: bool,
    pub intra_freq_reselection_allowed: bool,
    pub freq_band_indicator: u8,
    pub si_window_length_ms: SiWindowLength,
    pub si_periodicity_rf: SiPeriodicity,
}

impl Sib1 {
    pub fn encode(&self, out: &mut [u8]) -> LteResult<usize> {
        if self.plmn_count == 0 || (self.plmn_count as usize) > MAX_PLMN_LIST {
            return Err(LteError::InvalidArg);
        }
        if self.cell_id > 0x0FFF_FFFF {
            return Err(LteError::InvalidArg);
        }
        if self.freq_band_indicator == 0 || self.freq_band_indicator > 64 {
            return Err(LteError::InvalidArg);
        }
        let mut w = BitWriter::new(out);
        // BCCH-DL-SCH tag: c1(0) + systemInformationBlockType1(1)
        w.write_bit(false)?;
        w.write_bit(true)?;
        w.write_constrained_uint(self.plmn_count as u32, 1, MAX_PLMN_LIST as u32)?;
        for i in 0..(self.plmn_count as usize) {
            let entry = &self.plmn_list[i];
            entry.plmn.validate()?;
            for &d in &entry.plmn.mcc {
                w.write_constrained_uint(d as u32, 0, 9)?;
            }
            w.write_bool(entry.plmn.mnc_len == 3)?;
            for j in 0..(entry.plmn.mnc_len as usize) {
                w.write_constrained_uint(entry.plmn.mnc[j] as u32, 0, 9)?;
            }
            w.write_bool(entry.cell_reserved_for_operator_use)?;
        }
        w.write_bits(self.tac as u64, 16)?;
        w.write_bits(self.cell_id as u64, 28)?;
        w.write_bool(self.cell_barred)?;
        w.write_bool(self.intra_freq_reselection_allowed)?;
        w.write_constrained_uint(self.freq_band_indicator as u32, 1, 64)?;
        w.write_constrained_uint(self.si_window_length_ms as u32, 0, 6)?;
        w.write_constrained_uint(self.si_periodicity_rf as u32, 0, 6)?;
        w.finish()
    }

    pub fn decode(bytes: &[u8]) -> LteResult<Self> {
        let mut r = BitReader::new(bytes);
        if r.read_bit()? || !r.read_bit()? {
            return Err(LteError::ParseError);
        }
        let plmn_count = r.read_constrained_uint(1, MAX_PLMN_LIST as u32)? as u8;
        let mut plmn_list = [PlmnIdentityInfo::default(); MAX_PLMN_LIST];
        for i in 0..(plmn_count as usize) {
            let mcc = [
                r.read_constrained_uint(0, 9)? as u8,
                r.read_constrained_uint(0, 9)? as u8,
                r.read_constrained_uint(0, 9)? as u8,
            ];
            let mnc_len = if r.read_bool()? { 3 } else { 2 };
            let mut mnc = [0u8; 3];
            for j in 0..(mnc_len as usize) {
                mnc[j] = r.read_constrained_uint(0, 9)? as u8;
            }
            let cell_reserved_for_operator_use = r.read_bool()?;
            plmn_list[i] = PlmnIdentityInfo {
                plmn: PlmnId { mcc, mnc, mnc_len },
                cell_reserved_for_operator_use,
            };
        }
        let tac = r.read_bits(16)? as u16;
        let cell_id = r.read_bits(28)? as u32;
        let cell_barred = r.read_bool()?;
        let intra_freq_reselection_allowed = r.read_bool()?;
        let freq_band_indicator = r.read_constrained_uint(1, 64)? as u8;
        let si_window_length_ms = SiWindowLength::from_idx(r.read_constrained_uint(0, 6)?)?;
        let si_periodicity_rf = SiPeriodicity::from_idx(r.read_constrained_uint(0, 6)?)?;
        Ok(Self {
            plmn_list,
            plmn_count,
            tac,
            cell_id,
            cell_barred,
            intra_freq_reselection_allowed,
            freq_band_indicator,
            si_window_length_ms,
            si_periodicity_rf,
        })
    }
}

const BW_PRB_TABLE: [u8; 6] = [6, 15, 25, 50, 75, 100];
const T300_T301_TABLE: [u16; 8] = [100, 200, 300, 400, 600, 1000, 1500, 2000];
const T310_TABLE: [u16; 7] = [0, 50, 100, 200, 500, 1000, 2000];
const T311_TABLE: [u16; 7] = [1000, 3000, 5000, 10000, 15000, 20000, 30000];
const N310_TABLE: [u8; 8] = [1, 2, 3, 4, 6, 8, 10, 20];
const N311_TABLE: [u8; 8] = [1, 2, 3, 4, 5, 6, 8, 10];

fn idx_u8(table: &[u8], val: u8) -> LteResult<u32> {
    table
        .iter()
        .position(|&x| x == val)
        .map(|i| i as u32)
        .ok_or(LteError::InvalidArg)
}

fn idx_u16(table: &[u16], val: u16) -> LteResult<u32> {
    table
        .iter()
        .position(|&x| x == val)
        .map(|i| i as u32)
        .ok_or(LteError::InvalidArg)
}

/// `SystemInformationBlockType2` (3GPP TS 36.331 §6.3.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sib2 {
    pub ul_earfcn: Option<u32>,
    pub ul_bw_prb: u8,
    pub prach_config_index: u8,
    pub root_seq_index: u16,
    pub zero_correlation_zone: u8,
    pub t300_ms: u16,
    pub t301_ms: u16,
    pub t310_ms: u16,
    pub t311_ms: u16,
    pub n310: u8,
    pub n311: u8,
}

impl Sib2 {
    pub fn encode(&self, out: &mut [u8]) -> LteResult<usize> {
        let mut w = BitWriter::new(out);
        // BCCH-DL-SCH tag: c1(0) + systemInformation(0) + sib2 marker(1)
        w.write_bit(false)?;
        w.write_bit(false)?;
        w.write_bit(true)?;
        if let Some(earfcn) = self.ul_earfcn {
            if earfcn > 262_143 {
                return Err(LteError::InvalidArg);
            }
            w.write_bool(true)?;
            w.write_bits(earfcn as u64, 18)?;
        } else {
            w.write_bool(false)?;
        }
        w.write_constrained_uint(idx_u8(&BW_PRB_TABLE, self.ul_bw_prb)?, 0, 5)?;
        w.write_constrained_uint(self.prach_config_index as u32, 0, 63)?;
        w.write_constrained_uint(self.root_seq_index as u32, 0, 837)?;
        w.write_constrained_uint(self.zero_correlation_zone as u32, 0, 15)?;
        w.write_constrained_uint(idx_u16(&T300_T301_TABLE, self.t300_ms)?, 0, 7)?;
        w.write_constrained_uint(idx_u16(&T300_T301_TABLE, self.t301_ms)?, 0, 7)?;
        w.write_constrained_uint(idx_u16(&T310_TABLE, self.t310_ms)?, 0, 6)?;
        w.write_constrained_uint(idx_u16(&T311_TABLE, self.t311_ms)?, 0, 6)?;
        w.write_constrained_uint(idx_u8(&N310_TABLE, self.n310)?, 0, 7)?;
        w.write_constrained_uint(idx_u8(&N311_TABLE, self.n311)?, 0, 7)?;
        w.finish()
    }

    pub fn decode(bytes: &[u8]) -> LteResult<Self> {
        let mut r = BitReader::new(bytes);
        if r.read_bit()? || r.read_bit()? || !r.read_bit()? {
            return Err(LteError::ParseError);
        }
        let ul_earfcn = if r.read_bool()? {
            Some(r.read_bits(18)? as u32)
        } else {
            None
        };
        let ul_bw_prb = BW_PRB_TABLE[r.read_constrained_uint(0, 5)? as usize];
        let prach_config_index = r.read_constrained_uint(0, 63)? as u8;
        let root_seq_index = r.read_constrained_uint(0, 837)? as u16;
        let zero_correlation_zone = r.read_constrained_uint(0, 15)? as u8;
        let t300_ms = T300_T301_TABLE[r.read_constrained_uint(0, 7)? as usize];
        let t301_ms = T300_T301_TABLE[r.read_constrained_uint(0, 7)? as usize];
        let t310_ms = T310_TABLE[r.read_constrained_uint(0, 6)? as usize];
        let t311_ms = T311_TABLE[r.read_constrained_uint(0, 6)? as usize];
        let n310 = N310_TABLE[r.read_constrained_uint(0, 7)? as usize];
        let n311 = N311_TABLE[r.read_constrained_uint(0, 7)? as usize];
        Ok(Self {
            ul_earfcn,
            ul_bw_prb,
            prach_config_index,
            root_seq_index,
            zero_correlation_zone,
            t300_ms,
            t301_ms,
            t310_ms,
            t311_ms,
            n310,
            n311,
        })
    }
}

/// 40-bit S-TMSI used inside `RrcConnectionRequest`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct STmsi {
    pub mmec: u8,
    pub m_tmsi: u32,
}

/// `InitialUE-Identity` in `RrcConnectionRequest` (exact 40-bit payload).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InitialUeIdentity {
    STmsi(STmsi),
    RandomValue([u8; 5]),
}

/// `EstablishmentCause` (TS 36.331 §6.2.2, 3-bit enum).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum EstablishmentCause {
    Emergency = 0,
    HighPriorityAccess = 1,
    MtAccess = 2,
    MoSignalling = 3,
    MoData = 4,
    DelayTolerantAccess = 5,
}

impl EstablishmentCause {
    const fn from_idx(idx: u32) -> LteResult<Self> {
        match idx {
            0 => Ok(Self::Emergency),
            1 => Ok(Self::HighPriorityAccess),
            2 => Ok(Self::MtAccess),
            3 => Ok(Self::MoSignalling),
            4 => Ok(Self::MoData),
            5 => Ok(Self::DelayTolerantAccess),
            _ => Err(LteError::ParseError),
        }
    }
}

/// `UL-CCCH-Message` carrying `RRCConnectionRequest` (exact 48-bit TS 36.331 layout).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RrcConnectionRequest {
    pub ue_identity: InitialUeIdentity,
    pub establishment_cause: EstablishmentCause,
}

impl RrcConnectionRequest {
    pub const ENCODED_LEN: usize = 6;

    pub fn encode(&self, out: &mut [u8]) -> LteResult<usize> {
        let mut w = BitWriter::new(out);
        // UL-CCCH-MessageType: c1 (0)
        w.write_bit(false)?;
        // c1: rrcConnectionRequest (1)
        w.write_bit(true)?;
        // criticalExtensions: rrcConnectionRequest-r8 (0)
        w.write_bit(false)?;
        match self.ue_identity {
            InitialUeIdentity::STmsi(s) => {
                w.write_bit(false)?;
                w.write_bits(s.mmec as u64, 8)?;
                w.write_bits(s.m_tmsi as u64, 32)?;
            }
            InitialUeIdentity::RandomValue(rv) => {
                w.write_bit(true)?;
                for &b in &rv {
                    w.write_bits(b as u64, 8)?;
                }
            }
        }
        w.write_bits(self.establishment_cause as u64, 3)?;
        // spare BIT STRING (SIZE(1))
        w.write_bit(false)?;
        w.finish()
    }

    pub fn decode(bytes: &[u8]) -> LteResult<Self> {
        if bytes.len() < Self::ENCODED_LEN {
            return Err(LteError::BufferTooShort);
        }
        let mut r = BitReader::new(bytes);
        let msg_type_c1 = r.read_bit()?;
        let is_conn_req = r.read_bit()?;
        let crit_ext_r8 = r.read_bit()?;
        if msg_type_c1 || !is_conn_req || crit_ext_r8 {
            return Err(LteError::ParseError);
        }
        let ue_identity = if !r.read_bit()? {
            let mmec = r.read_bits(8)? as u8;
            let m_tmsi = r.read_bits(32)? as u32;
            InitialUeIdentity::STmsi(STmsi { mmec, m_tmsi })
        } else {
            let mut rv = [0u8; 5];
            for slot in &mut rv {
                *slot = r.read_bits(8)? as u8;
            }
            InitialUeIdentity::RandomValue(rv)
        };
        let establishment_cause = EstablishmentCause::from_idx(r.read_bits(3)? as u32)?;
        let _spare = r.read_bit()?;
        Ok(Self {
            ue_identity,
            establishment_cause,
        })
    }
}

/// `DL-CCCH-Message` carrying `RRCConnectionSetup`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RrcConnectionSetup {
    pub rrc_transaction_id: u8,
    pub srb1_t_poll_retransmit_ms: u16,
    pub srb1_t_reordering_ms: u16,
    pub srb1_max_retx_threshold: u8,
    pub sr_config_index: Option<u8>,
}

impl RrcConnectionSetup {
    pub fn encode(&self, out: &mut [u8]) -> LteResult<usize> {
        if self.rrc_transaction_id > 3 {
            return Err(LteError::InvalidArg);
        }
        let mut w = BitWriter::new(out);
        // DL-CCCH c1(0) + rrcConnectionSetup(3 -> 11)
        w.write_bit(false)?;
        w.write_bits(3, 2)?;
        w.write_constrained_uint(self.rrc_transaction_id as u32, 0, 3)?;
        w.write_bits(self.srb1_t_poll_retransmit_ms as u64, 10)?;
        w.write_bits(self.srb1_t_reordering_ms as u64, 8)?;
        w.write_bits(self.srb1_max_retx_threshold as u64, 5)?;
        if let Some(sr_idx) = self.sr_config_index {
            w.write_bool(true)?;
            w.write_bits(sr_idx as u64, 8)?;
        } else {
            w.write_bool(false)?;
        }
        w.finish()
    }

    pub fn decode(bytes: &[u8]) -> LteResult<Self> {
        let mut r = BitReader::new(bytes);
        if r.read_bit()? || r.read_bits(2)? != 3 {
            return Err(LteError::ParseError);
        }
        let rrc_transaction_id = r.read_constrained_uint(0, 3)? as u8;
        let srb1_t_poll_retransmit_ms = r.read_bits(10)? as u16;
        let srb1_t_reordering_ms = r.read_bits(8)? as u16;
        let srb1_max_retx_threshold = r.read_bits(5)? as u8;
        let sr_config_index = if r.read_bool()? {
            Some(r.read_bits(8)? as u8)
        } else {
            None
        };
        Ok(Self {
            rrc_transaction_id,
            srb1_t_poll_retransmit_ms,
            srb1_t_reordering_ms,
            srb1_max_retx_threshold,
            sr_config_index,
        })
    }
}

/// Fixed-capacity `dedicatedInfoNAS` container embedded in RRC messages.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NasContainer {
    pub data: [u8; MAX_NAS_CONTAINER_LEN],
    pub len: usize,
}

impl Default for NasContainer {
    fn default() -> Self {
        Self {
            data: [0u8; MAX_NAS_CONTAINER_LEN],
            len: 0,
        }
    }
}

impl NasContainer {
    pub fn from_slice(src: &[u8]) -> LteResult<Self> {
        if src.len() > MAX_NAS_CONTAINER_LEN {
            return Err(LteError::BufferTooSmall);
        }
        let mut out = Self::default();
        out.data[..src.len()].copy_from_slice(src);
        out.len = src.len();
        Ok(out)
    }

    #[inline]
    pub fn as_slice(&self) -> &[u8] {
        &self.data[..self.len]
    }
}

// DL-DCCH message tags (4 bits after c1=0).
const DL_DCCH_RECONFIG: u64 = 4;
const DL_DCCH_RELEASE: u64 = 5;
const DL_DCCH_SECURITY_MODE_CMD: u64 = 6;
const DL_DCCH_DL_INFO_TRANSFER: u64 = 1;

// UL-DCCH message tags (4 bits after c1=0).
const UL_DCCH_SETUP_COMPLETE: u64 = 4;
const UL_DCCH_RECONFIG_COMPLETE: u64 = 2;
const UL_DCCH_SECURITY_MODE_COMPLETE: u64 = 5;
const UL_DCCH_UL_INFO_TRANSFER: u64 = 9;

/// `UL-DCCH-Message`: `RRCConnectionSetupComplete`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RrcConnectionSetupComplete {
    pub rrc_transaction_id: u8,
    pub selected_plmn_identity: u8,
    pub dedicated_info_nas: NasContainer,
}

impl RrcConnectionSetupComplete {
    pub fn encode(&self, out: &mut [u8]) -> LteResult<usize> {
        if self.rrc_transaction_id > 3
            || self.selected_plmn_identity == 0
            || self.selected_plmn_identity > MAX_PLMN_LIST as u8
        {
            return Err(LteError::InvalidArg);
        }
        let mut w = BitWriter::new(out);
        w.write_bit(false)?;
        w.write_bits(UL_DCCH_SETUP_COMPLETE, 4)?;
        w.write_constrained_uint(self.rrc_transaction_id as u32, 0, 3)?;
        w.write_constrained_uint(self.selected_plmn_identity as u32, 1, MAX_PLMN_LIST as u32)?;
        w.write_octet_string(self.dedicated_info_nas.as_slice())?;
        w.finish()
    }

    pub fn decode(bytes: &[u8]) -> LteResult<Self> {
        let mut r = BitReader::new(bytes);
        if r.read_bit()? || r.read_bits(4)? != UL_DCCH_SETUP_COMPLETE {
            return Err(LteError::ParseError);
        }
        let rrc_transaction_id = r.read_constrained_uint(0, 3)? as u8;
        let selected_plmn_identity = r.read_constrained_uint(1, MAX_PLMN_LIST as u32)? as u8;
        let mut dedicated_info_nas = NasContainer::default();
        dedicated_info_nas.len = r.read_octet_string(&mut dedicated_info_nas.data)?;
        Ok(Self {
            rrc_transaction_id,
            selected_plmn_identity,
            dedicated_info_nas,
        })
    }
}

/// `DL-DCCH-Message`: `SecurityModeCommand` (AS security activation).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RrcSecurityModeCommand {
    pub rrc_transaction_id: u8,
    pub cipher_algo: CipherAlgo,
    pub integrity_algo: IntegrityAlgo,
}

impl RrcSecurityModeCommand {
    pub fn encode(&self, out: &mut [u8]) -> LteResult<usize> {
        if self.rrc_transaction_id > 3 {
            return Err(LteError::InvalidArg);
        }
        let mut w = BitWriter::new(out);
        w.write_bit(false)?;
        w.write_bits(DL_DCCH_SECURITY_MODE_CMD, 4)?;
        w.write_constrained_uint(self.rrc_transaction_id as u32, 0, 3)?;
        w.write_constrained_uint(self.cipher_algo as u32, 0, 3)?;
        w.write_constrained_uint(self.integrity_algo as u32, 0, 3)?;
        w.finish()
    }

    pub fn decode(bytes: &[u8]) -> LteResult<Self> {
        let mut r = BitReader::new(bytes);
        if r.read_bit()? || r.read_bits(4)? != DL_DCCH_SECURITY_MODE_CMD {
            return Err(LteError::ParseError);
        }
        let rrc_transaction_id = r.read_constrained_uint(0, 3)? as u8;
        let cipher_algo =
            CipherAlgo::from_u8(r.read_constrained_uint(0, 3)? as u8).ok_or(LteError::ParseError)?;
        let integrity_algo = IntegrityAlgo::from_u8(r.read_constrained_uint(0, 3)? as u8)
            .ok_or(LteError::ParseError)?;
        Ok(Self {
            rrc_transaction_id,
            cipher_algo,
            integrity_algo,
        })
    }
}

/// `UL-DCCH-Message`: `SecurityModeComplete`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RrcSecurityModeComplete {
    pub rrc_transaction_id: u8,
}

impl RrcSecurityModeComplete {
    pub fn encode(&self, out: &mut [u8]) -> LteResult<usize> {
        if self.rrc_transaction_id > 3 {
            return Err(LteError::InvalidArg);
        }
        let mut w = BitWriter::new(out);
        w.write_bit(false)?;
        w.write_bits(UL_DCCH_SECURITY_MODE_COMPLETE, 4)?;
        w.write_constrained_uint(self.rrc_transaction_id as u32, 0, 3)?;
        w.finish()
    }

    pub fn decode(bytes: &[u8]) -> LteResult<Self> {
        let mut r = BitReader::new(bytes);
        if r.read_bit()? || r.read_bits(4)? != UL_DCCH_SECURITY_MODE_COMPLETE {
            return Err(LteError::ParseError);
        }
        Ok(Self {
            rrc_transaction_id: r.read_constrained_uint(0, 3)? as u8,
        })
    }
}

/// `DRB-ToAddMod` configuration element inside `RrcConnectionReconfiguration`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DrbToAddMod {
    pub eps_bearer_id: u8,
    pub drb_id: u8,
    pub pdcp_sn_12bit: bool,
    pub rlc_am: bool,
    pub logical_channel_id: u8,
}

/// `DL-DCCH-Message`: `RRCConnectionReconfiguration`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RrcConnectionReconfiguration {
    pub rrc_transaction_id: u8,
    pub drb_to_add: Option<DrbToAddMod>,
    pub dedicated_info_nas: NasContainer,
}

impl RrcConnectionReconfiguration {
    pub fn encode(&self, out: &mut [u8]) -> LteResult<usize> {
        if self.rrc_transaction_id > 3 {
            return Err(LteError::InvalidArg);
        }
        let mut w = BitWriter::new(out);
        w.write_bit(false)?;
        w.write_bits(DL_DCCH_RECONFIG, 4)?;
        w.write_constrained_uint(self.rrc_transaction_id as u32, 0, 3)?;
        if let Some(drb) = self.drb_to_add {
            if drb.drb_id == 0 || drb.drb_id > 32 || drb.eps_bearer_id > 15 {
                return Err(LteError::InvalidArg);
            }
            if drb.logical_channel_id < 3 || drb.logical_channel_id > 10 {
                return Err(LteError::InvalidArg);
            }
            w.write_bool(true)?;
            w.write_constrained_uint(drb.eps_bearer_id as u32, 0, 15)?;
            w.write_constrained_uint(drb.drb_id as u32, 1, 32)?;
            w.write_bool(drb.pdcp_sn_12bit)?;
            w.write_bool(drb.rlc_am)?;
            w.write_constrained_uint(drb.logical_channel_id as u32, 3, 10)?;
        } else {
            w.write_bool(false)?;
        }
        if self.dedicated_info_nas.len > 0 {
            w.write_bool(true)?;
            w.write_octet_string(self.dedicated_info_nas.as_slice())?;
        } else {
            w.write_bool(false)?;
        }
        w.finish()
    }

    pub fn decode(bytes: &[u8]) -> LteResult<Self> {
        let mut r = BitReader::new(bytes);
        if r.read_bit()? || r.read_bits(4)? != DL_DCCH_RECONFIG {
            return Err(LteError::ParseError);
        }
        let rrc_transaction_id = r.read_constrained_uint(0, 3)? as u8;
        let drb_to_add = if r.read_bool()? {
            Some(DrbToAddMod {
                eps_bearer_id: r.read_constrained_uint(0, 15)? as u8,
                drb_id: r.read_constrained_uint(1, 32)? as u8,
                pdcp_sn_12bit: r.read_bool()?,
                rlc_am: r.read_bool()?,
                logical_channel_id: r.read_constrained_uint(3, 10)? as u8,
            })
        } else {
            None
        };
        let mut dedicated_info_nas = NasContainer::default();
        if r.read_bool()? {
            dedicated_info_nas.len = r.read_octet_string(&mut dedicated_info_nas.data)?;
        }
        Ok(Self {
            rrc_transaction_id,
            drb_to_add,
            dedicated_info_nas,
        })
    }
}

/// `UL-DCCH-Message`: `RRCConnectionReconfigurationComplete`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RrcConnectionReconfigurationComplete {
    pub rrc_transaction_id: u8,
}

impl RrcConnectionReconfigurationComplete {
    pub fn encode(&self, out: &mut [u8]) -> LteResult<usize> {
        if self.rrc_transaction_id > 3 {
            return Err(LteError::InvalidArg);
        }
        let mut w = BitWriter::new(out);
        w.write_bit(false)?;
        w.write_bits(UL_DCCH_RECONFIG_COMPLETE, 4)?;
        w.write_constrained_uint(self.rrc_transaction_id as u32, 0, 3)?;
        w.finish()
    }

    pub fn decode(bytes: &[u8]) -> LteResult<Self> {
        let mut r = BitReader::new(bytes);
        if r.read_bit()? || r.read_bits(4)? != UL_DCCH_RECONFIG_COMPLETE {
            return Err(LteError::ParseError);
        }
        Ok(Self {
            rrc_transaction_id: r.read_constrained_uint(0, 3)? as u8,
        })
    }
}

/// `ReleaseCause` (TS 36.331 §6.2.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum ReleaseCause {
    LoadBalancingTauRequired = 0,
    Other = 1,
    CsFallbackHighPriority = 2,
}

impl ReleaseCause {
    const fn from_idx(idx: u32) -> LteResult<Self> {
        match idx {
            0 => Ok(Self::LoadBalancingTauRequired),
            1 => Ok(Self::Other),
            2 => Ok(Self::CsFallbackHighPriority),
            _ => Err(LteError::ParseError),
        }
    }
}

/// `DL-DCCH-Message`: `RRCConnectionRelease`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RrcConnectionRelease {
    pub rrc_transaction_id: u8,
    pub release_cause: ReleaseCause,
}

impl RrcConnectionRelease {
    pub fn encode(&self, out: &mut [u8]) -> LteResult<usize> {
        if self.rrc_transaction_id > 3 {
            return Err(LteError::InvalidArg);
        }
        let mut w = BitWriter::new(out);
        w.write_bit(false)?;
        w.write_bits(DL_DCCH_RELEASE, 4)?;
        w.write_constrained_uint(self.rrc_transaction_id as u32, 0, 3)?;
        w.write_constrained_uint(self.release_cause as u32, 0, 2)?;
        w.finish()
    }

    pub fn decode(bytes: &[u8]) -> LteResult<Self> {
        let mut r = BitReader::new(bytes);
        if r.read_bit()? || r.read_bits(4)? != DL_DCCH_RELEASE {
            return Err(LteError::ParseError);
        }
        Ok(Self {
            rrc_transaction_id: r.read_constrained_uint(0, 3)? as u8,
            release_cause: ReleaseCause::from_idx(r.read_constrained_uint(0, 2)?)?,
        })
    }
}

/// `DL-DCCH-Message`: `DLInformationTransfer` carrying a NAS PDU.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DlInformationTransfer {
    pub rrc_transaction_id: u8,
    pub dedicated_info_nas: NasContainer,
}

impl DlInformationTransfer {
    pub fn encode(&self, out: &mut [u8]) -> LteResult<usize> {
        if self.rrc_transaction_id > 3 {
            return Err(LteError::InvalidArg);
        }
        let mut w = BitWriter::new(out);
        w.write_bit(false)?;
        w.write_bits(DL_DCCH_DL_INFO_TRANSFER, 4)?;
        w.write_constrained_uint(self.rrc_transaction_id as u32, 0, 3)?;
        w.write_octet_string(self.dedicated_info_nas.as_slice())?;
        w.finish()
    }

    pub fn decode(bytes: &[u8]) -> LteResult<Self> {
        let mut r = BitReader::new(bytes);
        if r.read_bit()? || r.read_bits(4)? != DL_DCCH_DL_INFO_TRANSFER {
            return Err(LteError::ParseError);
        }
        let rrc_transaction_id = r.read_constrained_uint(0, 3)? as u8;
        let mut dedicated_info_nas = NasContainer::default();
        dedicated_info_nas.len = r.read_octet_string(&mut dedicated_info_nas.data)?;
        Ok(Self {
            rrc_transaction_id,
            dedicated_info_nas,
        })
    }
}

/// `UL-DCCH-Message`: `ULInformationTransfer` carrying a NAS PDU.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UlInformationTransfer {
    pub dedicated_info_nas: NasContainer,
}

impl UlInformationTransfer {
    pub fn encode(&self, out: &mut [u8]) -> LteResult<usize> {
        let mut w = BitWriter::new(out);
        w.write_bit(false)?;
        w.write_bits(UL_DCCH_UL_INFO_TRANSFER, 4)?;
        w.write_octet_string(self.dedicated_info_nas.as_slice())?;
        w.finish()
    }

    pub fn decode(bytes: &[u8]) -> LteResult<Self> {
        let mut r = BitReader::new(bytes);
        if r.read_bit()? || r.read_bits(4)? != UL_DCCH_UL_INFO_TRANSFER {
            return Err(LteError::ParseError);
        }
        let mut dedicated_info_nas = NasContainer::default();
        dedicated_info_nas.len = r.read_octet_string(&mut dedicated_info_nas.data)?;
        Ok(Self { dedicated_info_nas })
    }
}

/// Tagged `DL-DCCH-Message` discriminator helper.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DlDcchMessage {
    DlInformationTransfer(DlInformationTransfer),
    RrcConnectionReconfiguration(RrcConnectionReconfiguration),
    RrcConnectionRelease(RrcConnectionRelease),
    SecurityModeCommand(RrcSecurityModeCommand),
}

impl DlDcchMessage {
    pub fn decode(bytes: &[u8]) -> LteResult<Self> {
        let mut r = BitReader::new(bytes);
        if r.read_bit()? {
            return Err(LteError::ParseError);
        }
        match r.read_bits(4)? {
            DL_DCCH_DL_INFO_TRANSFER => {
                Ok(Self::DlInformationTransfer(DlInformationTransfer::decode(bytes)?))
            }
            DL_DCCH_RECONFIG => Ok(Self::RrcConnectionReconfiguration(
                RrcConnectionReconfiguration::decode(bytes)?,
            )),
            DL_DCCH_RELEASE => Ok(Self::RrcConnectionRelease(RrcConnectionRelease::decode(bytes)?)),
            DL_DCCH_SECURITY_MODE_CMD => {
                Ok(Self::SecurityModeCommand(RrcSecurityModeCommand::decode(bytes)?))
            }
            _ => Err(LteError::Unsupported),
        }
    }
}

/// Tagged `UL-DCCH-Message` discriminator helper.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UlDcchMessage {
    RrcConnectionReconfigurationComplete(RrcConnectionReconfigurationComplete),
    RrcConnectionSetupComplete(RrcConnectionSetupComplete),
    SecurityModeComplete(RrcSecurityModeComplete),
    UlInformationTransfer(UlInformationTransfer),
}

impl UlDcchMessage {
    pub fn decode(bytes: &[u8]) -> LteResult<Self> {
        let mut r = BitReader::new(bytes);
        if r.read_bit()? {
            return Err(LteError::ParseError);
        }
        match r.read_bits(4)? {
            UL_DCCH_RECONFIG_COMPLETE => Ok(Self::RrcConnectionReconfigurationComplete(
                RrcConnectionReconfigurationComplete::decode(bytes)?,
            )),
            UL_DCCH_SETUP_COMPLETE => Ok(Self::RrcConnectionSetupComplete(
                RrcConnectionSetupComplete::decode(bytes)?,
            )),
            UL_DCCH_SECURITY_MODE_COMPLETE => {
                Ok(Self::SecurityModeComplete(RrcSecurityModeComplete::decode(bytes)?))
            }
            UL_DCCH_UL_INFO_TRANSFER => {
                Ok(Self::UlInformationTransfer(UlInformationTransfer::decode(bytes)?))
            }
            _ => Err(LteError::Unsupported),
        }
    }
}
