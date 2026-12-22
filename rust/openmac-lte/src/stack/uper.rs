//! Bit-level ASN.1 UPER reader/writer and 3GPP TS 36.331 RRC/SIB codecs.
//!
//! Implements ITU-T X.691 Unaligned PER (UPER) and 3GPP TS 36.331 wire codecs for:
//! - `BCCH-DL-SCH-Message`: `SystemInformationBlockType1` (`SIB1`) and
//!   `SystemInformation` carrying `SystemInformationBlockType2` (`SIB2`).
//! - `UL-CCCH-Message`: `RRCConnectionRequest` (exact 48-bit layout).
//! - `DL-CCCH-Message`: `RRCConnectionSetup`.
//! - `DL-DCCH-Message`: `DLInformationTransfer`, `SecurityModeCommand`,
//!   `RRCConnectionReconfiguration`, `RRCConnectionRelease`.
//! - `UL-DCCH-Message`: `RRCConnectionSetupComplete`, `SecurityModeComplete`,
//!   `RRCConnectionReconfigurationComplete`, `ULInformationTransfer`.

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

    /// Writes an ASN.1 UPER constrained signed integer (`min..=max`).
    pub fn write_constrained_int(&mut self, value: i32, min: i32, max: i32) -> LteResult<()> {
        if min > max || value < min || value > max {
            return Err(LteError::InvalidArg);
        }
        let offset = (value as i64 - min as i64) as u32;
        let span = (max as i64 - min as i64) as u32;
        self.write_constrained_uint(offset, 0, span)
    }

    /// Writes an ITU-T X.691 §10.6 normally small non-negative whole number.
    pub fn write_normally_small_uint(&mut self, value: u32) -> LteResult<()> {
        if value < 64 {
            self.write_bit(false)?;
            self.write_bits(value as u64, 6)
        } else {
            self.write_bit(true)?;
            let bytes = value.to_be_bytes();
            let start = bytes.iter().position(|&b| b != 0).unwrap_or(3);
            let slice = &bytes[start..];
            self.write_length_determinant(slice.len())?;
            for &b in slice {
                self.write_bits(b as u64, 8)?;
            }
            Ok(())
        }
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

    pub fn skip_bits(&mut self, nbits: usize) -> LteResult<()> {
        if self.remaining_bits() < nbits {
            return Err(LteError::BufferTooShort);
        }
        self.bit_pos += nbits;
        Ok(())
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

    /// Reads an ASN.1 UPER constrained signed integer (`min..=max`).
    pub fn read_constrained_int(&mut self, min: i32, max: i32) -> LteResult<i32> {
        if min > max {
            return Err(LteError::InvalidArg);
        }
        let span = (max as i64 - min as i64) as u32;
        let offset = self.read_constrained_uint(0, span)? as i64;
        Ok((min as i64 + offset) as i32)
    }

    /// Reads an ITU-T X.691 §10.6 normally small non-negative whole number.
    pub fn read_normally_small_uint(&mut self) -> LteResult<u32> {
        if !self.read_bit()? {
            Ok(self.read_bits(6)? as u32)
        } else {
            let nbytes = self.read_length_determinant()?;
            if nbytes == 0 || nbytes > 4 {
                return Err(LteError::ParseError);
            }
            Ok(self.read_bits(nbytes * 8)? as u32)
        }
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

    /// Skips trailing ITU-T X.691 §18.7 SEQUENCE extension additions (normally small bitmap + open types).
    pub fn skip_sequence_extensions(&mut self) -> LteResult<()> {
        let bitmap_len = if !self.read_bit()? {
            (self.read_bits(6)? as usize) + 1
        } else {
            self.read_length_determinant()?
        };
        let mut present = 0usize;
        for _ in 0..bitmap_len {
            if self.read_bit()? {
                present += 1;
            }
        }
        for _ in 0..present {
            let open_octets = self.read_length_determinant()?;
            let open_bits = open_octets.checked_mul(8).ok_or(LteError::ParseError)?;
            self.skip_bits(open_bits)?;
        }
        Ok(())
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

/// `TDD-Config` carried in `SIB1` on TDD bands (3GPP TS 36.331 §6.3.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TddSib1Config {
    /// Uplink/downlink subframe assignment (`sa0..sa6`, `0..=6`).
    pub subframe_assignment: u8,
    /// Special subframe pattern (`ssp0..ssp8`, `0..=8`).
    pub special_subframe_pattern: u8,
}

/// `SystemInformationBlockType1` (exact 3GPP TS 36.331 §6.2.2 UPER wire layout).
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
    /// Minimum required RX level in cell (`-70..=-22`, represents `val * 2` dBm).
    pub q_rx_lev_min: i8,
    /// Optional TDD subframe configuration (`Some` for TDD bands such as B38/B40/B41).
    pub tdd_config: Option<TddSib1Config>,
    /// System information value tag (`0..=31`).
    pub system_info_value_tag: u8,
}

impl Sib1 {
    /// Constructs an FDD `Sib1` with standard default `q_rx_lev_min = -64` (-128 dBm)
    /// and `system_info_value_tag = 0`.
    pub const fn new_fdd(
        plmn: PlmnId,
        tac: u16,
        cell_id: u32,
        freq_band_indicator: u8,
        si_window_length_ms: SiWindowLength,
        si_periodicity_rf: SiPeriodicity,
    ) -> Self {
        let empty = PlmnIdentityInfo {
            plmn: PlmnId::new([0, 0, 0], [0, 0, 0], 0),
            cell_reserved_for_operator_use: false,
        };
        let mut plmn_list = [empty; MAX_PLMN_LIST];
        plmn_list[0] = PlmnIdentityInfo {
            plmn,
            cell_reserved_for_operator_use: false,
        };
        Self {
            plmn_list,
            plmn_count: 1,
            tac,
            cell_id,
            cell_barred: false,
            intra_freq_reselection_allowed: true,
            freq_band_indicator,
            si_window_length_ms,
            si_periodicity_rf,
            q_rx_lev_min: -64,
            tdd_config: None,
            system_info_value_tag: 0,
        }
    }

    /// Encodes a 3GPP TS 36.331 `BCCH-DL-SCH-Message` containing `SystemInformationBlockType1`.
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
        if !(-70..=-22).contains(&self.q_rx_lev_min) {
            return Err(LteError::InvalidArg);
        }
        if self.system_info_value_tag > 31 {
            return Err(LteError::InvalidArg);
        }
        if let Some(tdd) = self.tdd_config {
            if tdd.subframe_assignment > 6 || tdd.special_subframe_pattern > 8 {
                return Err(LteError::InvalidArg);
            }
        }

        let mut w = BitWriter::new(out);
        // BCCH-DL-SCH-Message: c1(0) -> systemInformationBlockType1(1)
        w.write_bit(false)?;
        w.write_bit(true)?;
        // SystemInformationBlockType1 optional bitmap: p-Max, tdd-Config, nonCriticalExtension
        w.write_bool(false)?;
        w.write_bool(self.tdd_config.is_some())?;
        w.write_bool(false)?;

        // cellAccessRelatedInfo optional bitmap: csg-Identity
        w.write_bool(false)?;
        // plmn-IdentityList SEQUENCE (SIZE (1..6))
        w.write_constrained_uint(self.plmn_count as u32, 1, MAX_PLMN_LIST as u32)?;
        for i in 0..(self.plmn_count as usize) {
            let entry = &self.plmn_list[i];
            entry.plmn.validate()?;
            // PLMN-Identity: mcc OPTIONAL (present = true)
            w.write_bool(true)?;
            for &d in &entry.plmn.mcc {
                w.write_constrained_uint(d as u32, 0, 9)?;
            }
            // mnc SEQUENCE (SIZE (2..3))
            w.write_bool(entry.plmn.mnc_len == 3)?;
            for j in 0..(entry.plmn.mnc_len as usize) {
                w.write_constrained_uint(entry.plmn.mnc[j] as u32, 0, 9)?;
            }
            // cellReservedForOperatorUse: reserved(0), notReserved(1)
            w.write_bool(!entry.cell_reserved_for_operator_use)?;
        }
        w.write_bits(self.tac as u64, 16)?;
        w.write_bits(self.cell_id as u64, 28)?;
        // cellBarred: barred(0), notBarred(1)
        w.write_bool(!self.cell_barred)?;
        // intraFreqReselection: allowed(0), notAllowed(1)
        w.write_bool(!self.intra_freq_reselection_allowed)?;
        // csg-Indication: BOOLEAN
        w.write_bool(false)?;

        // cellSelectionInfo: q-RxLevMinOffset OPTIONAL (absent)
        w.write_bool(false)?;
        w.write_constrained_int(self.q_rx_lev_min as i32, -70, -22)?;

        // freqBandIndicator INTEGER (1..64)
        w.write_constrained_uint(self.freq_band_indicator as u32, 1, 64)?;

        // schedulingInfoList SEQUENCE (SIZE (1..32)) -> 1 entry carrying implicit SIB2
        w.write_constrained_uint(1, 1, 32)?;
        w.write_constrained_uint(self.si_periodicity_rf as u32, 0, 6)?;
        // sib-MappingInfo SEQUENCE (SIZE (0..31)) -> empty (SIB2 is implicit in entry 0)
        w.write_constrained_uint(0, 0, 31)?;

        // Optional tdd-Config
        if let Some(tdd) = self.tdd_config {
            w.write_constrained_uint(tdd.subframe_assignment as u32, 0, 6)?;
            w.write_constrained_uint(tdd.special_subframe_pattern as u32, 0, 8)?;
        }

        // si-WindowLength ENUMERATED (0..6)
        w.write_constrained_uint(self.si_window_length_ms as u32, 0, 6)?;
        // systemInfoValueTag INTEGER (0..31)
        w.write_constrained_uint(self.system_info_value_tag as u32, 0, 31)?;
        w.finish()
    }

    /// Decodes a 3GPP TS 36.331 `BCCH-DL-SCH-Message` containing `SystemInformationBlockType1`.
    pub fn decode(bytes: &[u8]) -> LteResult<Self> {
        let mut r = BitReader::new(bytes);
        // BCCH-DL-SCH-Message: c1(0) -> systemInformationBlockType1(1)
        if r.read_bit()? || !r.read_bit()? {
            return Err(LteError::ParseError);
        }
        // SystemInformationBlockType1 3-bit optional bitmap
        let p_max_present = r.read_bool()?;
        let tdd_config_present = r.read_bool()?;
        let _non_critical_ext_present = r.read_bool()?;

        // cellAccessRelatedInfo 1-bit optional bitmap (csg-Identity)
        let csg_id_present = r.read_bool()?;
        let plmn_count = r.read_constrained_uint(1, MAX_PLMN_LIST as u32)? as u8;
        let mut plmn_list = [PlmnIdentityInfo::default(); MAX_PLMN_LIST];
        for i in 0..(plmn_count as usize) {
            let mcc_present = r.read_bool()?;
            let mcc = if mcc_present {
                [
                    r.read_constrained_uint(0, 9)? as u8,
                    r.read_constrained_uint(0, 9)? as u8,
                    r.read_constrained_uint(0, 9)? as u8,
                ]
            } else if i > 0 {
                // Per TS 36.331 §6.2.2, absent MCC inherits from the preceding PLMN entry.
                plmn_list[i - 1].plmn.mcc
            } else {
                return Err(LteError::ParseError);
            };
            let mnc_len = if r.read_bool()? { 3 } else { 2 };
            let mut mnc = [0u8; 3];
            for j in 0..(mnc_len as usize) {
                mnc[j] = r.read_constrained_uint(0, 9)? as u8;
            }
            // cellReservedForOperatorUse: reserved(0), notReserved(1)
            let cell_reserved_for_operator_use = !r.read_bool()?;
            plmn_list[i] = PlmnIdentityInfo {
                plmn: PlmnId { mcc, mnc, mnc_len },
                cell_reserved_for_operator_use,
            };
        }
        let tac = r.read_bits(16)? as u16;
        let cell_id = r.read_bits(28)? as u32;
        // cellBarred: barred(0), notBarred(1)
        let cell_barred = !r.read_bool()?;
        // intraFreqReselection: allowed(0), notAllowed(1)
        let intra_freq_reselection_allowed = !r.read_bool()?;
        let _csg_indication = r.read_bool()?;
        if csg_id_present {
            r.skip_bits(27)?;
        }

        // cellSelectionInfo
        let q_rx_lev_min_offset_present = r.read_bool()?;
        let q_rx_lev_min = r.read_constrained_int(-70, -22)? as i8;
        if q_rx_lev_min_offset_present {
            let _offset = r.read_constrained_uint(1, 8)?;
        }

        if p_max_present {
            let _p_max = r.read_constrained_int(-30, 33)?;
        }

        let freq_band_indicator = r.read_constrained_uint(1, 64)? as u8;

        // schedulingInfoList SEQUENCE (SIZE (1..32))
        let sched_count = r.read_constrained_uint(1, 32)? as usize;
        let mut si_periodicity_rf = SiPeriodicity::Rf16;
        for idx in 0..sched_count {
            let periodicity = SiPeriodicity::from_idx(r.read_constrained_uint(0, 6)?)?;
            if idx == 0 {
                si_periodicity_rf = periodicity;
            }
            let mapping_len = r.read_constrained_uint(0, 31)? as usize;
            for _ in 0..mapping_len {
                // SIB-Type ENUMERATED (16 root values 0..=15, extensible)
                if !r.read_bit()? {
                    let _sib_type = r.read_bits(4)?;
                } else {
                    let _ext_sib_type = r.read_normally_small_uint()?;
                }
            }
        }

        let tdd_config = if tdd_config_present {
            let subframe_assignment = r.read_constrained_uint(0, 6)? as u8;
            let special_subframe_pattern = r.read_constrained_uint(0, 8)? as u8;
            Some(TddSib1Config {
                subframe_assignment,
                special_subframe_pattern,
            })
        } else {
            None
        };

        let si_window_length_ms = SiWindowLength::from_idx(r.read_constrained_uint(0, 6)?)?;
        let system_info_value_tag = r.read_constrained_uint(0, 31)? as u8;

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
            q_rx_lev_min,
            tdd_config,
            system_info_value_tag,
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

/// `SoundingRS-UL-ConfigCommon` `setup` parameters (3GPP TS 36.331 §6.3.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SrsUlConfigCommon {
    /// `srs-BandwidthConfig` (`bw0..bw7`, `0..=7`). For 6 PRB TDD, only `bw7` (`7`, 4 PRB) fits.
    pub srs_bw_cfg: u8,
    /// `srs-SubframeConfig` (`sc0..sc15`, `0..=15`). For Config 1 U->D boundaries, `sc2` (`2` => SF 3, 8).
    pub srs_subframe_cfg: u8,
    /// `ackNackSRS-SimultaneousTransmission`.
    pub ack_nack_srs_simul_tx: bool,
}

impl SrsUlConfigCommon {
    /// Frozen profile for 6-PRB TDD Config 1 (`bw7` = PRB `1..=4`, `sc2` = SF `3, 8`, simultaneous ACK/NACK).
    pub const TDD_CFG1_BW7_SC2: Self = Self {
        srs_bw_cfg: 7,
        srs_subframe_cfg: 2,
        ack_nack_srs_simul_tx: true,
    };
}

/// `SystemInformationBlockType2` carried in `SystemInformation` (exact 3GPP TS 36.331 §6.3.1 UPER).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sib2 {
    /// Optional UL EARFCN (`0..=65535` in Rel-8 `freqInfo`; `None` means default FDD/TDD duplex offset).
    pub ul_earfcn: Option<u32>,
    /// UL bandwidth in PRBs (`6`, `15`, `25`, `50`, `75`, `100`, or `0` when omitted/same as DL).
    pub ul_bw_prb: u8,
    /// `PRACH-ConfigInfo.prach-ConfigIndex` (`0..=63`).
    pub prach_config_index: u8,
    /// `PRACH-ConfigSIB.rootSequenceIndex` (`0..=837`).
    pub root_seq_index: u16,
    /// `PRACH-ConfigInfo.highSpeedFlag`.
    pub high_speed_flag: bool,
    /// `PRACH-ConfigInfo.zeroCorrelationZoneConfig` (`0..=15`).
    pub zero_correlation_zone: u8,
    /// `PRACH-ConfigInfo.prach-FreqOffset` (`0..=94`).
    pub prach_freq_offset: u8,
    pub t300_ms: u16,
    pub t301_ms: u16,
    pub t310_ms: u16,
    pub t311_ms: u16,
    pub n310: u8,
    pub n311: u8,
}

impl Sib2 {
    /// Encodes a 3GPP TS 36.331 `BCCH-DL-SCH-Message -> SystemInformation` carrying `SIB2`
    /// with `soundingRS-UL-ConfigCommon = release(0)`.
    pub fn encode(&self, out: &mut [u8]) -> LteResult<usize> {
        self.encode_with_srs(None, out)
    }

    /// Encodes a 3GPP TS 36.331 `BCCH-DL-SCH-Message -> SystemInformation` carrying `SIB2`
    /// and an optional `soundingRS-UL-ConfigCommon` (`setup` when `Some`, `release` when `None`).
    pub fn encode_with_srs(
        &self,
        srs: Option<SrsUlConfigCommon>,
        out: &mut [u8],
    ) -> LteResult<usize> {
        if let Some(s) = srs {
            if s.srs_bw_cfg > 7 || s.srs_subframe_cfg > 15 {
                return Err(LteError::InvalidArg);
            }
        }
        if let Some(earfcn) = self.ul_earfcn {
            if earfcn > 65_535 {
                return Err(LteError::InvalidArg);
            }
        }
        if self.prach_config_index > 63
            || self.root_seq_index > 837
            || self.zero_correlation_zone > 15
            || self.prach_freq_offset > 94
        {
            return Err(LteError::InvalidArg);
        }
        let ul_bw_idx = if self.ul_bw_prb == 0 {
            None
        } else {
            Some(idx_u8(&BW_PRB_TABLE, self.ul_bw_prb)?)
        };

        let mut w = BitWriter::new(out);
        // BCCH-DL-SCH-Message: c1(0) -> systemInformation(0)
        w.write_bit(false)?;
        w.write_bit(false)?;
        // SystemInformation.criticalExtensions: systemInformation-r8(0)
        w.write_bit(false)?;
        // SystemInformation-r8-IEs: nonCriticalExtension OPTIONAL (absent)
        w.write_bool(false)?;
        // sib-TypeAndInfo SEQUENCE (SIZE (1..32)) -> 1 entry
        w.write_constrained_uint(1, 1, 32)?;
        // CHOICE (10 root alternatives 0..=9, extensible): ext=0, sib2=0
        w.write_bit(false)?;
        w.write_constrained_uint(0, 0, 9)?;

        // SystemInformationBlockType2: ext=0, opt(ac-BarringInfo=0, mbsfn-SubframeConfigList=0)
        w.write_bit(false)?;
        w.write_bool(false)?;
        w.write_bool(false)?;

        // radioResourceConfigCommon (RadioResourceConfigCommonSIB): ext=0
        w.write_bit(false)?;
        // 1. rach-ConfigCommon (ext=0)
        w.write_bit(false)?;
        // preambleInfo: preamblesGroupAConfig OPTIONAL (absent), numberOfRA-Preambles = n52 (12)
        w.write_bool(false)?;
        w.write_constrained_uint(12, 0, 15)?;
        // powerRampingParameters: dB2 (1), dBm-104 (8)
        w.write_constrained_uint(1, 0, 3)?;
        w.write_constrained_uint(8, 0, 15)?;
        // ra-SupervisionInfo: preambleTransMax=n10 (6), ra-ResponseWindowSize=sf10 (7),
        // mac-ContentionResolutionTimer=sf48 (5)
        w.write_constrained_uint(6, 0, 10)?;
        w.write_constrained_uint(7, 0, 7)?;
        w.write_constrained_uint(5, 0, 7)?;
        // maxHARQ-Msg3Tx INTEGER (1..8) -> 4
        w.write_constrained_uint(4, 1, 8)?;

        // 2. bcch-Config: modificationPeriodCoeff = n2 (0)
        w.write_constrained_uint(0, 0, 3)?;

        // 3. pcch-Config: defaultPagingCycle = rf128 (2), nB = oneT (2)
        w.write_constrained_uint(2, 0, 3)?;
        w.write_constrained_uint(2, 0, 7)?;

        // 4. prach-Config (PRACH-ConfigSIB)
        w.write_constrained_uint(self.root_seq_index as u32, 0, 837)?;
        w.write_constrained_uint(self.prach_config_index as u32, 0, 63)?;
        w.write_bool(self.high_speed_flag)?;
        w.write_constrained_uint(self.zero_correlation_zone as u32, 0, 15)?;
        w.write_constrained_uint(self.prach_freq_offset as u32, 0, 94)?;

        // 5. pdsch-ConfigCommon: referenceSignalPower = 18 dBm (-60..=50), p-b = 0 (0..=3)
        w.write_constrained_int(18, -60, 50)?;
        w.write_constrained_uint(0, 0, 3)?;

        // 6. pusch-ConfigCommon
        w.write_constrained_uint(1, 1, 4)?; // n-SB = 1
        w.write_bit(false)?; // hoppingMode = interSubFrame
        w.write_constrained_uint(0, 0, 98)?; // pusch-HoppingOffset = 0
        w.write_bool(false)?; // enable64QAM = false
        w.write_bool(false)?; // groupHoppingEnabled = false
        w.write_constrained_uint(0, 0, 29)?; // groupAssignmentPUSCH = 0
        w.write_bool(false)?; // sequenceHoppingEnabled = false
        w.write_constrained_uint(0, 0, 7)?; // cyclicShift = 0

        // 7. pucch-ConfigCommon
        w.write_constrained_uint(0, 0, 2)?; // deltaPUCCH-Shift = ds1
        w.write_constrained_uint(1, 0, 98)?; // nRB-CQI = 1
        w.write_constrained_uint(0, 0, 7)?; // nCS-AN = 0
        w.write_constrained_uint(12, 0, 2047)?; // n1PUCCH-AN = 12

        // 8. soundingRS-UL-ConfigCommon: CHOICE { release(0), setup(1) }
        if let Some(s) = srs {
            w.write_bit(true)?;
            // srs-MaxUpPts OPTIONAL (absent), srs-BandwidthConfig (3b), srs-SubframeConfig (4b),
            // ackNackSRS-SimultaneousTransmission (1b)
            w.write_bool(false)?;
            w.write_constrained_uint(s.srs_bw_cfg as u32, 0, 7)?;
            w.write_constrained_uint(s.srs_subframe_cfg as u32, 0, 15)?;
            w.write_bool(s.ack_nack_srs_simul_tx)?;
        } else {
            w.write_bit(false)?;
        }

        // 9. uplinkPowerControlCommon
        w.write_constrained_int(-96, -126, 24)?; // p0-NominalPUSCH
        w.write_constrained_uint(5, 0, 7)?; // alpha = al08
        w.write_constrained_int(-117, -127, -96)?; // p0-NominalPUCCH
        w.write_constrained_uint(1, 0, 2)?; // deltaF-PUCCH-Format1 = deltaF0
        w.write_constrained_uint(1, 0, 2)?; // deltaF-PUCCH-Format1b = deltaF3
        w.write_constrained_uint(1, 0, 3)?; // deltaF-PUCCH-Format2 = deltaF0
        w.write_constrained_uint(1, 0, 2)?; // deltaF-PUCCH-Format2a = deltaF0
        w.write_constrained_uint(1, 0, 2)?; // deltaF-PUCCH-Format2b = deltaF0
        w.write_constrained_int(4, -1, 6)?; // deltaPreambleMsg3 = 4

        // 10. ul-CyclicPrefixLength: len1(0)
        w.write_bit(false)?;

        // ue-TimersAndConstants (ext=0)
        w.write_bit(false)?;
        w.write_constrained_uint(idx_u16(&T300_T301_TABLE, self.t300_ms)?, 0, 7)?;
        w.write_constrained_uint(idx_u16(&T300_T301_TABLE, self.t301_ms)?, 0, 7)?;
        w.write_constrained_uint(idx_u16(&T310_TABLE, self.t310_ms)?, 0, 6)?;
        w.write_constrained_uint(idx_u8(&N310_TABLE, self.n310)?, 0, 7)?;
        w.write_constrained_uint(idx_u16(&T311_TABLE, self.t311_ms)?, 0, 6)?;
        w.write_constrained_uint(idx_u8(&N311_TABLE, self.n311)?, 0, 7)?;

        // freqInfo: opt(ul-CarrierFreq, ul-Bandwidth)
        w.write_bool(self.ul_earfcn.is_some())?;
        w.write_bool(ul_bw_idx.is_some())?;
        if let Some(earfcn) = self.ul_earfcn {
            w.write_constrained_uint(earfcn, 0, 65_535)?;
        }
        if let Some(bw_i) = ul_bw_idx {
            w.write_constrained_uint(bw_i, 0, 5)?;
        }
        w.write_constrained_uint(1, 1, 32)?; // additionalSpectrumEmission = 1

        // timeAlignmentTimerCommon = infinity(7)
        w.write_constrained_uint(7, 0, 7)?;
        w.finish()
    }

    /// Decodes a 3GPP TS 36.331 `BCCH-DL-SCH-Message -> SystemInformation` whose first entry is `SIB2`.
    pub fn decode(bytes: &[u8]) -> LteResult<Self> {
        Self::decode_with_srs(bytes).map(|(sib2, _)| sib2)
    }

    /// Decodes `SIB2` together with optional `soundingRS-UL-ConfigCommon` `setup` fields.
    pub fn decode_with_srs(bytes: &[u8]) -> LteResult<(Self, Option<SrsUlConfigCommon>)> {
        let mut r = BitReader::new(bytes);
        // BCCH-DL-SCH-Message: c1(0) -> systemInformation(0)
        if r.read_bit()? || r.read_bit()? {
            return Err(LteError::ParseError);
        }
        // SystemInformation.criticalExtensions: systemInformation-r8(0)
        if r.read_bit()? {
            return Err(LteError::ParseError);
        }
        // SystemInformation-r8-IEs: nonCriticalExtension OPTIONAL
        let _non_crit_ext = r.read_bool()?;
        let _sib_count = r.read_constrained_uint(1, 32)?;
        // First sib-TypeAndInfo CHOICE: ext must be 0 and index 0 == sib2
        if r.read_bit()? {
            return Err(LteError::ParseError);
        }
        let sib_choice = r.read_constrained_uint(0, 9)?;
        if sib_choice != 0 {
            return Err(LteError::ParseError);
        }

        // SystemInformationBlockType2: ext flag + 2-bit optional bitmap
        let _sib2_ext = r.read_bit()?;
        let ac_barring_present = r.read_bool()?;
        let mbsfn_present = r.read_bool()?;

        // Optional ac-BarringInfo
        if ac_barring_present {
            let mo_sig_present = r.read_bool()?;
            let mo_data_present = r.read_bool()?;
            let _ac_emerg = r.read_bool()?;
            if mo_sig_present {
                // AC-BarringConfig: 4b factor + 3b time + 5b specialAC = 12 bits
                r.skip_bits(12)?;
            }
            if mo_data_present {
                r.skip_bits(12)?;
            }
        }

        // radioResourceConfigCommon (RadioResourceConfigCommonSIB)
        let rrc_common_ext = r.read_bit()?;

        // 1. rach-ConfigCommon
        let rach_ext = r.read_bit()?;
        let group_a_present = r.read_bool()?;
        let _num_ra_preambles = r.read_constrained_uint(0, 15)?;
        if group_a_present {
            let group_a_ext = r.read_bit()?;
            let _size_group_a = r.read_constrained_uint(0, 14)?;
            let _msg_size_group_a = r.read_constrained_uint(0, 3)?;
            let _msg_pwr_off_group_b = r.read_constrained_uint(0, 7)?;
            if group_a_ext {
                r.skip_sequence_extensions()?;
            }
        }
        // powerRampingParameters (2b + 4b)
        r.skip_bits(6)?;
        // ra-SupervisionInfo: preambleTransMax (0..=10, 4b) + ra-ResponseWindowSize (3b) + mac-ContentionResolutionTimer (3b)
        let _preamble_trans_max = r.read_constrained_uint(0, 10)?;
        r.skip_bits(6)?;
        // maxHARQ-Msg3Tx (1..=8, 3b)
        let _max_harq_msg3 = r.read_constrained_uint(1, 8)?;
        if rach_ext {
            r.skip_sequence_extensions()?;
        }

        // 2. bcch-Config (2b)
        r.skip_bits(2)?;
        // 3. pcch-Config (2b + 3b)
        r.skip_bits(5)?;

        // 4. prach-Config (PRACH-ConfigSIB)
        let root_seq_index = r.read_constrained_uint(0, 837)? as u16;
        let prach_config_index = r.read_constrained_uint(0, 63)? as u8;
        let high_speed_flag = r.read_bool()?;
        let zero_correlation_zone = r.read_constrained_uint(0, 15)? as u8;
        let prach_freq_offset = r.read_constrained_uint(0, 94)? as u8;

        // 5. pdsch-ConfigCommon: referenceSignalPower (-60..=50 -> 7b), p-b (0..=3 -> 2b)
        let _ref_sig_pwr = r.read_constrained_int(-60, 50)?;
        let _p_b = r.read_constrained_uint(0, 3)?;

        // 6. pusch-ConfigCommon:
        //    n-SB (1..4 -> 2b), hoppingMode (1b), pusch-HoppingOffset (0..98 -> 7b), enable64QAM (1b),
        //    groupHoppingEnabled (1b), groupAssignmentPUSCH (0..29 -> 5b),
        //    sequenceHoppingEnabled (1b), cyclicShift (0..7 -> 3b)
        let _n_sb = r.read_constrained_uint(1, 4)?;
        let _hop_mode = r.read_bit()?;
        let _hop_off = r.read_constrained_uint(0, 98)?;
        let _en_64qam = r.read_bool()?;
        let _grp_hop = r.read_bool()?;
        let _grp_assign = r.read_constrained_uint(0, 29)?;
        let _seq_hop = r.read_bool()?;
        let _cyc_shift = r.read_constrained_uint(0, 7)?;

        // 7. pucch-ConfigCommon:
        //    deltaPUCCH-Shift (0..2 -> 2b), nRB-CQI (0..98 -> 7b), nCS-AN (0..7 -> 3b), n1PUCCH-AN (0..2047 -> 11b)
        let _delta_pucch = r.read_constrained_uint(0, 2)?;
        let _n_rb_cqi = r.read_constrained_uint(0, 98)?;
        let _n_cs_an = r.read_constrained_uint(0, 7)?;
        let _n1_pucch = r.read_constrained_uint(0, 2047)?;

        // 8. soundingRS-UL-ConfigCommon: CHOICE { release(0), setup(1) }
        let srs_config = if r.read_bit()? {
            // setup: srs-MaxUpPts opt (1b, 1-value enum = 0b) + srs-BandwidthConfig (3b)
            // + srs-SubframeConfig (4b) + ackNackSRS-SimultaneousTransmission (1b)
            let _srs_max_up_pts_present = r.read_bool()?;
            let srs_bw_cfg = r.read_constrained_uint(0, 7)? as u8;
            let srs_subframe_cfg = r.read_constrained_uint(0, 15)? as u8;
            let ack_nack_srs_simul_tx = r.read_bool()?;
            Some(SrsUlConfigCommon {
                srs_bw_cfg,
                srs_subframe_cfg,
                ack_nack_srs_simul_tx,
            })
        } else {
            None
        };

        // 9. uplinkPowerControlCommon:
        //    p0-NominalPUSCH (-126..24 -> 8b), alpha (0..7 -> 3b), p0-NominalPUCCH (-127..-96 -> 5b),
        //    deltaFList-PUCCH (5 fields: 0..2, 0..2, 0..3, 0..2, 0..2), deltaPreambleMsg3 (-1..6 -> 3b)
        let _p0_pusch = r.read_constrained_int(-126, 24)?;
        let _alpha = r.read_constrained_uint(0, 7)?;
        let _p0_pucch = r.read_constrained_int(-127, -96)?;
        let _df1 = r.read_constrained_uint(0, 2)?;
        let _df1b = r.read_constrained_uint(0, 2)?;
        let _df2 = r.read_constrained_uint(0, 3)?;
        let _df2a = r.read_constrained_uint(0, 2)?;
        let _df2b = r.read_constrained_uint(0, 2)?;
        let _delta_msg3 = r.read_constrained_int(-1, 6)?;

        // 10. ul-CyclicPrefixLength (1b)
        let _ul_cp = r.read_bit()?;

        if rrc_common_ext {
            r.skip_sequence_extensions()?;
        }

        // ue-TimersAndConstants (extensible SEQUENCE)
        let timers_ext = r.read_bit()?;
        let t300_ms = T300_T301_TABLE[r.read_constrained_uint(0, 7)? as usize];
        let t301_ms = T300_T301_TABLE[r.read_constrained_uint(0, 7)? as usize];
        let t310_ms = T310_TABLE[r.read_constrained_uint(0, 6)? as usize];
        let n310 = N310_TABLE[r.read_constrained_uint(0, 7)? as usize];
        let t311_ms = T311_TABLE[r.read_constrained_uint(0, 6)? as usize];
        let n311 = N311_TABLE[r.read_constrained_uint(0, 7)? as usize];
        if timers_ext {
            r.skip_sequence_extensions()?;
        }

        // freqInfo
        let ul_freq_present = r.read_bool()?;
        let ul_bw_present = r.read_bool()?;
        let ul_earfcn = if ul_freq_present {
            Some(r.read_constrained_uint(0, 65_535)?)
        } else {
            None
        };
        let ul_bw_prb = if ul_bw_present {
            BW_PRB_TABLE[r.read_constrained_uint(0, 5)? as usize]
        } else {
            0
        };
        let _add_spec_emission = r.read_constrained_uint(1, 32)?;

        // Optional mbsfn-SubframeConfigList
        if mbsfn_present {
            let mbsfn_count = r.read_constrained_uint(1, 8)? as usize;
            for _ in 0..mbsfn_count {
                let _period = r.read_constrained_uint(0, 5)?;
                let _offset = r.read_constrained_uint(0, 7)?;
                if !r.read_bit()? {
                    // oneFrame BIT STRING (SIZE(6))
                    r.skip_bits(6)?;
                } else {
                    // fourFrames BIT STRING (SIZE(24))
                    r.skip_bits(24)?;
                }
            }
        }

        // timeAlignmentTimerCommon (0..=7 -> 3b)
        let _tat = r.read_constrained_uint(0, 7)?;

        Ok((
            Self {
                ul_earfcn,
                ul_bw_prb,
                prach_config_index,
                root_seq_index,
                high_speed_flag,
                zero_correlation_zone,
                prach_freq_offset,
                t300_ms,
                t301_ms,
                t310_ms,
                t311_ms,
                n310,
                n311,
            },
            srs_config,
        ))
    }
}

/// Tagged `BCCH-DL-SCH-Message` helper covering `SIB1` and `SystemInformation(SIB2)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BcchDlSchMessage {
    Sib1(Sib1),
    Sib2(Sib2, Option<SrsUlConfigCommon>),
}

impl BcchDlSchMessage {
    pub fn encode(&self, out: &mut [u8]) -> LteResult<usize> {
        match self {
            Self::Sib1(s1) => s1.encode(out),
            Self::Sib2(s2, srs) => s2.encode_with_srs(*srs, out),
        }
    }

    pub fn decode(bytes: &[u8]) -> LteResult<Self> {
        let mut r = BitReader::new(bytes);
        if r.read_bit()? {
            return Err(LteError::ParseError);
        }
        if r.read_bit()? {
            Ok(Self::Sib1(Sib1::decode(bytes)?))
        } else {
            let (s2, srs) = Sib2::decode_with_srs(bytes)?;
            Ok(Self::Sib2(s2, srs))
        }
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

/// `DL-CCCH-Message` carrying `RRCConnectionSetup` (TS 36.331 `c1`/`criticalExtensions` framing).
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
        // DL-CCCH-MessageType: c1(0) + rrcConnectionSetup(3)
        w.write_bit(false)?;
        w.write_bits(3, 2)?;
        // rrc-TransactionIdentifier (0..=3)
        w.write_constrained_uint(self.rrc_transaction_id as u32, 0, 3)?;
        // criticalExtensions: c1(0) + rrcConnectionSetup-r8(0 out of 8)
        w.write_bit(false)?;
        w.write_bits(0, 3)?;
        // rrcConnectionSetup-r8-IEs: nonCriticalExtension OPTIONAL (absent)
        w.write_bool(false)?;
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
        if r.read_bit()? || r.read_bits(3)? != 0 {
            return Err(LteError::ParseError);
        }
        let _non_crit_ext = r.read_bool()?;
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

/// `DL-CCCH-Message` carrying `RRCConnectionReject` (TS 36.331 §6.2.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RrcConnectionReject {
    /// `waitTime` in seconds (`1..=16`).
    pub wait_time_s: u8,
}

impl RrcConnectionReject {
    pub fn encode(&self, out: &mut [u8]) -> LteResult<usize> {
        if !(1..=16).contains(&self.wait_time_s) {
            return Err(LteError::InvalidArg);
        }
        let mut w = BitWriter::new(out);
        // DL-CCCH-MessageType: c1(0) + rrcConnectionReject(2)
        w.write_bit(false)?;
        w.write_bits(2, 2)?;
        // criticalExtensions: c1(0) + rrcConnectionReject-r8(0 out of 4)
        w.write_bit(false)?;
        w.write_bits(0, 2)?;
        // rrcConnectionReject-r8-IEs: nonCriticalExtension OPTIONAL (absent)
        w.write_bool(false)?;
        // waitTime INTEGER (1..16)
        w.write_constrained_uint(self.wait_time_s as u32, 1, 16)?;
        w.finish()
    }

    pub fn decode(bytes: &[u8]) -> LteResult<Self> {
        let mut r = BitReader::new(bytes);
        if r.read_bit()? || r.read_bits(2)? != 2 {
            return Err(LteError::ParseError);
        }
        if r.read_bit()? || r.read_bits(2)? != 0 {
            return Err(LteError::ParseError);
        }
        let _non_crit_ext = r.read_bool()?;
        let wait_time_s = r.read_constrained_uint(1, 16)? as u8;
        Ok(Self { wait_time_s })
    }
}

/// Tagged `DL-CCCH-Message` discriminator covering `RrcConnectionReject` and `RrcConnectionSetup`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DlCcchMessage {
    RrcConnectionReject(RrcConnectionReject),
    RrcConnectionSetup(RrcConnectionSetup),
}

impl DlCcchMessage {
    pub fn encode(&self, out: &mut [u8]) -> LteResult<usize> {
        match self {
            Self::RrcConnectionReject(rej) => rej.encode(out),
            Self::RrcConnectionSetup(setup) => setup.encode(out),
        }
    }

    pub fn decode(bytes: &[u8]) -> LteResult<Self> {
        let mut r = BitReader::new(bytes);
        if r.read_bit()? {
            return Err(LteError::ParseError);
        }
        match r.read_bits(2)? {
            2 => Ok(Self::RrcConnectionReject(RrcConnectionReject::decode(bytes)?)),
            3 => Ok(Self::RrcConnectionSetup(RrcConnectionSetup::decode(bytes)?)),
            _ => Err(LteError::Unsupported),
        }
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

// DL-DCCH message tags (4 bits after c1=0, TS 36.331 §6.2.1).
const DL_DCCH_DL_INFO_TRANSFER: u64 = 1;
const DL_DCCH_RECONFIG: u64 = 4;
const DL_DCCH_RELEASE: u64 = 5;
const DL_DCCH_SECURITY_MODE_CMD: u64 = 6;

// UL-DCCH message tags (4 bits after c1=0, TS 36.331 §6.2.1).
const UL_DCCH_RECONFIG_COMPLETE: u64 = 2;
const UL_DCCH_SETUP_COMPLETE: u64 = 4;
const UL_DCCH_SECURITY_MODE_COMPLETE: u64 = 5;
const UL_DCCH_UL_INFO_TRANSFER: u64 = 9;

/// `UL-DCCH-Message`: `RRCConnectionSetupComplete` (exact TS 36.331 §6.2.2 UPER layout).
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
        // UL-DCCH: c1(0) + rrcConnectionSetupComplete(4)
        w.write_bit(false)?;
        w.write_bits(UL_DCCH_SETUP_COMPLETE, 4)?;
        w.write_constrained_uint(self.rrc_transaction_id as u32, 0, 3)?;
        // criticalExtensions: c1(0) + rrcConnectionSetupComplete-r8(0 out of 4)
        w.write_bit(false)?;
        w.write_bits(0, 2)?;
        // RRCConnectionSetupComplete-r8-IEs optional bitmap: registeredMME=0, nonCriticalExtension=0
        w.write_bool(false)?;
        w.write_bool(false)?;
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
        if r.read_bit()? || r.read_bits(2)? != 0 {
            return Err(LteError::ParseError);
        }
        let registered_mme_present = r.read_bool()?;
        let _non_crit_ext = r.read_bool()?;
        let selected_plmn_identity = r.read_constrained_uint(1, MAX_PLMN_LIST as u32)? as u8;
        if registered_mme_present {
            // RegisteredMME: plmn-Identity OPTIONAL (1b) + mmegi (16b) + mmec (8b)
            if r.read_bool()? {
                if r.read_bool()? {
                    for _ in 0..3 {
                        let _ = r.read_constrained_uint(0, 9)?;
                    }
                }
                let mnc_len = if r.read_bool()? { 3 } else { 2 };
                for _ in 0..mnc_len {
                    let _ = r.read_constrained_uint(0, 9)?;
                }
            }
            r.skip_bits(24)?;
        }
        let mut dedicated_info_nas = NasContainer::default();
        dedicated_info_nas.len = r.read_octet_string(&mut dedicated_info_nas.data)?;
        Ok(Self {
            rrc_transaction_id,
            selected_plmn_identity,
            dedicated_info_nas,
        })
    }
}

/// `DL-DCCH-Message`: `SecurityModeCommand` (exact TS 36.331 §6.2.2 UPER layout).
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
        // DL-DCCH: c1(0) + securityModeCommand(6)
        w.write_bit(false)?;
        w.write_bits(DL_DCCH_SECURITY_MODE_CMD, 4)?;
        w.write_constrained_uint(self.rrc_transaction_id as u32, 0, 3)?;
        // criticalExtensions: c1(0) + securityModeCommand-r8(0 out of 4)
        w.write_bit(false)?;
        w.write_bits(0, 2)?;
        // SecurityModeCommand-r8-IEs: nonCriticalExtension OPTIONAL (absent)
        w.write_bool(false)?;
        // SecurityConfigSMC: ext=0
        w.write_bit(false)?;
        // SecurityAlgorithmConfig: cipheringAlgorithm (ext=0 + 3b root 0..=7),
        // integrityProtAlgorithm (ext=0 + 3b root 0..=7)
        w.write_bit(false)?;
        w.write_constrained_uint(self.cipher_algo as u32, 0, 7)?;
        w.write_bit(false)?;
        w.write_constrained_uint(self.integrity_algo as u32, 0, 7)?;
        w.finish()
    }

    pub fn decode(bytes: &[u8]) -> LteResult<Self> {
        let mut r = BitReader::new(bytes);
        if r.read_bit()? || r.read_bits(4)? != DL_DCCH_SECURITY_MODE_CMD {
            return Err(LteError::ParseError);
        }
        let rrc_transaction_id = r.read_constrained_uint(0, 3)? as u8;
        if r.read_bit()? || r.read_bits(2)? != 0 {
            return Err(LteError::ParseError);
        }
        let _non_crit_ext = r.read_bool()?;
        let _smc_ext = r.read_bit()?;
        if r.read_bit()? {
            return Err(LteError::Unsupported);
        }
        let cipher_algo =
            CipherAlgo::from_u8(r.read_constrained_uint(0, 7)? as u8).ok_or(LteError::ParseError)?;
        if r.read_bit()? {
            return Err(LteError::Unsupported);
        }
        let integrity_algo = IntegrityAlgo::from_u8(r.read_constrained_uint(0, 7)? as u8)
            .ok_or(LteError::ParseError)?;
        Ok(Self {
            rrc_transaction_id,
            cipher_algo,
            integrity_algo,
        })
    }
}

/// `UL-DCCH-Message`: `SecurityModeComplete` (exact TS 36.331 §6.2.2 UPER layout).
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
        // UL-DCCH: c1(0) + securityModeComplete(5)
        w.write_bit(false)?;
        w.write_bits(UL_DCCH_SECURITY_MODE_COMPLETE, 4)?;
        w.write_constrained_uint(self.rrc_transaction_id as u32, 0, 3)?;
        // criticalExtensions: securityModeComplete-r8(0) + nonCriticalExtension OPTIONAL (0)
        w.write_bit(false)?;
        w.write_bool(false)?;
        w.finish()
    }

    pub fn decode(bytes: &[u8]) -> LteResult<Self> {
        let mut r = BitReader::new(bytes);
        if r.read_bit()? || r.read_bits(4)? != UL_DCCH_SECURITY_MODE_COMPLETE {
            return Err(LteError::ParseError);
        }
        let rrc_transaction_id = r.read_constrained_uint(0, 3)? as u8;
        if r.read_bit()? {
            return Err(LteError::ParseError);
        }
        let _non_crit_ext = r.read_bool()?;
        Ok(Self { rrc_transaction_id })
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

/// `DL-DCCH-Message`: `RRCConnectionReconfiguration` (TS 36.331 `c1`/`criticalExtensions` framing).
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
        // DL-DCCH: c1(0) + rrcConnectionReconfiguration(4)
        w.write_bit(false)?;
        w.write_bits(DL_DCCH_RECONFIG, 4)?;
        w.write_constrained_uint(self.rrc_transaction_id as u32, 0, 3)?;
        // criticalExtensions: c1(0) + rrcConnectionReconfiguration-r8(0 out of 8)
        w.write_bit(false)?;
        w.write_bits(0, 3)?;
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
        if r.read_bit()? || r.read_bits(3)? != 0 {
            return Err(LteError::ParseError);
        }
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

/// `UL-DCCH-Message`: `RRCConnectionReconfigurationComplete` (exact TS 36.331 §6.2.2 UPER layout).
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
        // UL-DCCH: c1(0) + rrcConnectionReconfigurationComplete(2)
        w.write_bit(false)?;
        w.write_bits(UL_DCCH_RECONFIG_COMPLETE, 4)?;
        w.write_constrained_uint(self.rrc_transaction_id as u32, 0, 3)?;
        // criticalExtensions: r8(0) + nonCriticalExtension OPTIONAL (0)
        w.write_bit(false)?;
        w.write_bool(false)?;
        w.finish()
    }

    pub fn decode(bytes: &[u8]) -> LteResult<Self> {
        let mut r = BitReader::new(bytes);
        if r.read_bit()? || r.read_bits(4)? != UL_DCCH_RECONFIG_COMPLETE {
            return Err(LteError::ParseError);
        }
        let rrc_transaction_id = r.read_constrained_uint(0, 3)? as u8;
        if r.read_bit()? {
            return Err(LteError::ParseError);
        }
        let _non_crit_ext = r.read_bool()?;
        Ok(Self { rrc_transaction_id })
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

/// `DL-DCCH-Message`: `RRCConnectionRelease` (exact TS 36.331 §6.2.2 UPER layout).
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
        // DL-DCCH: c1(0) + rrcConnectionRelease(5)
        w.write_bit(false)?;
        w.write_bits(DL_DCCH_RELEASE, 4)?;
        w.write_constrained_uint(self.rrc_transaction_id as u32, 0, 3)?;
        // criticalExtensions: c1(0) + rrcConnectionRelease-r8(0 out of 4)
        w.write_bit(false)?;
        w.write_bits(0, 2)?;
        // RRCConnectionRelease-r8-IEs optional bitmap:
        // redirectedCarrierInfo, idleModeMobilityControlInfo, nonCriticalExtension
        w.write_bool(false)?;
        w.write_bool(false)?;
        w.write_bool(false)?;
        // releaseCause ENUMERATED (4 values: 0..=3)
        w.write_constrained_uint(self.release_cause as u32, 0, 3)?;
        w.finish()
    }

    pub fn decode(bytes: &[u8]) -> LteResult<Self> {
        let mut r = BitReader::new(bytes);
        if r.read_bit()? || r.read_bits(4)? != DL_DCCH_RELEASE {
            return Err(LteError::ParseError);
        }
        let rrc_transaction_id = r.read_constrained_uint(0, 3)? as u8;
        if r.read_bit()? || r.read_bits(2)? != 0 {
            return Err(LteError::ParseError);
        }
        // Optional bitmap (3 bits); optional redirection/mobility IEs follow releaseCause
        r.skip_bits(3)?;
        let release_cause = ReleaseCause::from_idx(r.read_constrained_uint(0, 3)?)?;
        Ok(Self {
            rrc_transaction_id,
            release_cause,
        })
    }
}

/// `DL-DCCH-Message`: `DLInformationTransfer` carrying a NAS PDU (exact TS 36.331 §6.2.2 UPER).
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
        // DL-DCCH: c1(0) + dlInformationTransfer(1)
        w.write_bit(false)?;
        w.write_bits(DL_DCCH_DL_INFO_TRANSFER, 4)?;
        w.write_constrained_uint(self.rrc_transaction_id as u32, 0, 3)?;
        // criticalExtensions: c1(0) + dlInformationTransfer-r8(0 out of 4)
        w.write_bit(false)?;
        w.write_bits(0, 2)?;
        // DLInformationTransfer-r8-IEs: nonCriticalExtension OPTIONAL (absent)
        w.write_bool(false)?;
        // dedicatedInfoType CHOICE (3 alternatives): dedicatedInfoNAS(0)
        w.write_constrained_uint(0, 0, 2)?;
        w.write_octet_string(self.dedicated_info_nas.as_slice())?;
        w.finish()
    }

    pub fn decode(bytes: &[u8]) -> LteResult<Self> {
        let mut r = BitReader::new(bytes);
        if r.read_bit()? || r.read_bits(4)? != DL_DCCH_DL_INFO_TRANSFER {
            return Err(LteError::ParseError);
        }
        let rrc_transaction_id = r.read_constrained_uint(0, 3)? as u8;
        if r.read_bit()? || r.read_bits(2)? != 0 {
            return Err(LteError::ParseError);
        }
        let _non_crit_ext = r.read_bool()?;
        if r.read_constrained_uint(0, 2)? != 0 {
            return Err(LteError::Unsupported);
        }
        let mut dedicated_info_nas = NasContainer::default();
        dedicated_info_nas.len = r.read_octet_string(&mut dedicated_info_nas.data)?;
        Ok(Self {
            rrc_transaction_id,
            dedicated_info_nas,
        })
    }
}

/// `UL-DCCH-Message`: `ULInformationTransfer` carrying a NAS PDU (exact TS 36.331 §6.2.2 UPER).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UlInformationTransfer {
    pub dedicated_info_nas: NasContainer,
}

impl UlInformationTransfer {
    pub fn encode(&self, out: &mut [u8]) -> LteResult<usize> {
        let mut w = BitWriter::new(out);
        // UL-DCCH: c1(0) + ulInformationTransfer(9)
        w.write_bit(false)?;
        w.write_bits(UL_DCCH_UL_INFO_TRANSFER, 4)?;
        // criticalExtensions: c1(0) + ulInformationTransfer-r8(0 out of 4)
        w.write_bit(false)?;
        w.write_bits(0, 2)?;
        // ULInformationTransfer-r8-IEs: nonCriticalExtension OPTIONAL (absent)
        w.write_bool(false)?;
        // dedicatedInfoType CHOICE (3 alternatives): dedicatedInfoNAS(0)
        w.write_constrained_uint(0, 0, 2)?;
        w.write_octet_string(self.dedicated_info_nas.as_slice())?;
        w.finish()
    }

    pub fn decode(bytes: &[u8]) -> LteResult<Self> {
        let mut r = BitReader::new(bytes);
        if r.read_bit()? || r.read_bits(4)? != UL_DCCH_UL_INFO_TRANSFER {
            return Err(LteError::ParseError);
        }
        if r.read_bit()? || r.read_bits(2)? != 0 {
            return Err(LteError::ParseError);
        }
        let _non_crit_ext = r.read_bool()?;
        if r.read_constrained_uint(0, 2)? != 0 {
            return Err(LteError::Unsupported);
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
