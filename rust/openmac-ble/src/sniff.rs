#![forbid(unsafe_code)]
#![deny(warnings, clippy::all)]
//! Promiscuous BLE link-layer sniffing helpers (G-21).
//!
//! Everything here is pure `core` and allocation free:
//!
//! - [`crc24_ble`], [`verify_crc24_ble`] and [`ble_whiten_inplace`] implement the
//!   Bluetooth Core Specification Vol 6 Part B §3.1.1 (CRC) and §3.2 (data whitening).
//! - [`configure_promisc_cs`] programs a RW-BLE control structure to listen for an arbitrary
//!   access address on one channel. It only writes control-structure words; the register-level
//!   behaviour on silicon is unverified (see the function documentation).
//! - [`SniffRing`] is a fixed-capacity, drop-oldest ring of captured packets.
//! - [`decode_ll_pdu`] decodes advertising and data channel PDU headers.
//! - [`write_pcapng_header`] and [`write_pcapng_epb`] emit Wireshark PCAPNG blocks using
//!   `LINKTYPE_BLUETOOTH_LE_LL_WITH_PHDR` (`DLT 256`).
//!
//! This module is receive/decode only. Nothing in it transmits.

use crate::em::{
    ControlStruct, CS_CNTL_RXBCN, CS_FORMAT_PASSIVE_SCAN, EM_CS_COUNT,
};

/// Fixed access address of every legacy advertising channel packet.
pub const BLE_ADV_ACCESS_ADDRESS: u32 = 0x8E89_BED6;
/// CRC preset for advertising channel packets.
pub const BLE_ADV_CRC_INIT: u32 = 0x0055_5555;
/// Largest link-layer PDU (2 byte header + 255 byte payload).
pub const MAX_LL_PDU_LEN: usize = 257;
/// Capacity of [`SniffPacket::pdu`].
pub const SNIFF_PDU_CAP: usize = 258;

/// [`SniffPacket::flags`]: the CRC was checked by the capture path.
pub const SNIFF_FLAG_CRC_CHECKED: u8 = 0x01;
/// [`SniffPacket::flags`]: the CRC checked out (only meaningful with `SNIFF_FLAG_CRC_CHECKED`).
pub const SNIFF_FLAG_CRC_OK: u8 = 0x02;

/// `LINKTYPE_BLUETOOTH_LE_LL_WITH_PHDR`.
pub const DLT_BLUETOOTH_LE_LL_WITH_PHDR: u16 = 256;
/// Snapshot length advertised in the PCAPNG interface description block.
pub const PCAPNG_SNAP_LEN: u32 = 512;
/// Size of the PCAPNG section header block written by [`write_pcapng_header`] (SHB part).
pub const PCAPNG_SHB_LEN: usize = 28;
/// Size of the PCAPNG interface description block.
pub const PCAPNG_IDB_LEN: usize = 20;

// Wireshark `pcap_bluetooth_le_ll_header` flag bits.
const PHDR_FLAG_DEWHITENED: u16 = 0x0001;
const PHDR_FLAG_SIGNAL_VALID: u16 = 0x0002;
const PHDR_FLAG_REF_AA_VALID: u16 = 0x0010;
const PHDR_FLAG_CRC_CHECKED: u16 = 0x0400;
const PHDR_FLAG_CRC_VALID: u16 = 0x0800;

/// Errors from the sniffer helpers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SniffError {
    /// BLE logical channel greater than 39.
    InvalidChannel,
    /// Control structure index outside `0..EM_CS_COUNT`.
    InvalidCsIndex,
    /// A numeric argument is out of range (for example a zero RX window).
    InvalidArg,
    /// The output buffer cannot hold the encoded block.
    BufferTooSmall,
    /// The PDU is shorter than its header or its type requires.
    Truncated,
    /// `pdu[1]` disagrees with the number of bytes supplied.
    LengthMismatch,
    /// The PDU is longer than the 257 byte link-layer maximum.
    PduTooLong,
    /// Data PDU with `LLID == 0` (reserved).
    InvalidLlid,
    /// Advertising PDU type is reserved or not decoded here.
    UnsupportedPduType(u8),
    /// The payload length is impossible for the advertising PDU type.
    InvalidPayloadLength,
}

/// PHY a packet was captured on.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum BlePhy {
    #[default]
    Le1M,
    Le2M,
    CodedS8,
    CodedS2,
}

// ---------------------------------------------------------------------------------------------
// CRC24 and whitening
// ---------------------------------------------------------------------------------------------

/// Reflected generator: `x^24 + x^10 + x^9 + x^6 + x^4 + x^3 + x + 1` (`0x00065B`) bit reversed
/// and with the feedback tap folded in at bit 23.
const CRC24_REFLECTED_POLY: u32 = 0x00DA_6000;

#[inline]
const fn reverse_bits24(mut value: u32) -> u32 {
    let mut out = 0u32;
    let mut i = 0;
    while i < 24 {
        out = (out << 1) | (value & 1);
        value >>= 1;
        i += 1;
    }
    out
}

/// Compute the BLE CRC-24 over `pdu` (header and payload, no access address).
///
/// `crc_init` is the CRC preset as carried in `CONNECT_IND.CRCInit` (little endian, 24 bits) or
/// [`BLE_ADV_CRC_INIT`] for advertising channels. The result is the three CRC bytes in over-the-air
/// order. The seed is bit reversed internally so the reflected register matches the specification
/// (`CRC-24/BLE`, check value `0xC25A56` for `"123456789"` with preset `0x555555`).
pub fn crc24_ble(crc_init: u32, pdu: &[u8]) -> [u8; 3] {
    let mut state = reverse_bits24(crc_init & 0x00FF_FFFF);
    for &byte in pdu {
        let mut cur = byte;
        for _ in 0..8 {
            let feedback = (state ^ cur as u32) & 1;
            cur >>= 1;
            state >>= 1;
            if feedback != 0 {
                state ^= CRC24_REFLECTED_POLY;
            }
        }
    }
    [state as u8, (state >> 8) as u8, (state >> 16) as u8]
}

/// Check `crc` against [`crc24_ble`] of `pdu`.
pub fn verify_crc24_ble(crc_init: u32, pdu: &[u8], crc: &[u8; 3]) -> bool {
    let computed = crc24_ble(crc_init, pdu);
    // Accumulate the difference so the comparison does not branch on the first mismatch.
    (computed[0] ^ crc[0]) | (computed[1] ^ crc[1]) | (computed[2] ^ crc[2]) == 0
}

/// Whiten or de-whiten `buf` in place for BLE logical channel `channel` (the operation is its
/// own inverse). `channel` is masked to six bits.
///
/// LFSR `x^7 + x^4 + 1`; position 0 is preset to 1 and positions 1 to 6 to the channel index,
/// most significant bit first. Data bits are processed least significant bit first.
pub fn ble_whiten_inplace(channel: u8, buf: &mut [u8]) {
    let ch = channel & 0x3F;
    // Bit `p` of `lfsr` holds register position `p`.
    let mut lfsr: u8 = 1;
    for k in 1..=6u8 {
        let bit = (ch >> (6 - k)) & 1;
        lfsr |= bit << k;
    }
    for byte in buf.iter_mut() {
        let mut mask = 0u8;
        for i in 0..8 {
            let out = (lfsr >> 6) & 1;
            mask |= out << i;
            lfsr = (lfsr << 1) & 0x7F;
            if out != 0 {
                lfsr |= 1;
                lfsr ^= 1 << 4;
            }
        }
        *byte ^= mask;
    }
}

// ---------------------------------------------------------------------------------------------
// Control structure programming
// ---------------------------------------------------------------------------------------------

/// Program control structure `cs` to listen on BLE logical `channel` (`0..=39`) for packets with
/// `access_addr` and CRC preset `crc_init`, accepting every advertiser or peer (no filtering).
///
/// `win_hs` is the RX window in half slots (non-zero, 14 bits). The words are modelled on the
/// passive scanner (`CS_FORMAT_PASSIVE_SCAN`). Whether the controller accepts arbitrary data
/// channel access addresses in that format has not been verified on hardware.
pub fn configure_promisc_cs(
    cs: &mut ControlStruct,
    cs_idx: u8,
    channel: u8,
    access_addr: u32,
    crc_init: u32,
    win_hs: u16,
) -> Result<(), SniffError> {
    if channel > 39 {
        return Err(SniffError::InvalidChannel);
    }
    if cs_idx as usize >= EM_CS_COUNT {
        return Err(SniffError::InvalidCsIndex);
    }
    if win_hs & 0x3FFF == 0 {
        return Err(SniffError::InvalidArg);
    }
    cs.set_cntl(CS_FORMAT_PASSIVE_SCAN | CS_CNTL_RXBCN | (1 << 10));
    cs.set_adv_linkcntl(cs_idx, false);
    cs.set_thrcntl_ratecntl(0x1000); // RXTHR = 1 << 12, 1M PHY
    cs.set_syncword(access_addr);
    cs.set_crcinit(crc_init & 0x00FF_FFFF);
    cs.set_filtpol_ralcntl(0); // accept everything
    cs.set_hopcntl(0x8000 | channel as u16); // FH_EN | channel
    cs.set_txrxcntl(0);
    cs.set_rxwincntl(0x8000 | (win_hs & 0x3FFF));
    cs.set_maxrxtime(win_hs & 0x3FFF);
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Capture ring
// ---------------------------------------------------------------------------------------------

/// One captured link-layer packet. `pdu[..pdu_len]` is the de-whitened header and payload.
#[derive(Clone, Copy, Debug)]
pub struct SniffPacket {
    pub timestamp_us: u64,
    pub access_addr: u32,
    pub crc: [u8; 3],
    pub channel: u8,
    pub rssi_dbm: i8,
    pub phy: BlePhy,
    /// `SNIFF_FLAG_*` bits.
    pub flags: u8,
    pub pdu_len: u16,
    pub pdu: [u8; SNIFF_PDU_CAP],
}

impl SniffPacket {
    /// An all-zero packet, usable in `const` contexts.
    pub const EMPTY: SniffPacket = SniffPacket {
        timestamp_us: 0,
        access_addr: 0,
        crc: [0; 3],
        channel: 0,
        rssi_dbm: 0,
        phy: BlePhy::Le1M,
        flags: 0,
        pdu_len: 0,
        pdu: [0; SNIFF_PDU_CAP],
    };

    /// Build a packet, copying `pdu`. Fails when it exceeds [`SNIFF_PDU_CAP`] or `channel > 39`.
    pub fn new(
        timestamp_us: u64,
        channel: u8,
        access_addr: u32,
        rssi_dbm: i8,
        pdu: &[u8],
        crc: [u8; 3],
    ) -> Result<Self, SniffError> {
        if channel > 39 {
            return Err(SniffError::InvalidChannel);
        }
        if pdu.len() > SNIFF_PDU_CAP {
            return Err(SniffError::PduTooLong);
        }
        let mut pkt = Self::EMPTY;
        pkt.timestamp_us = timestamp_us;
        pkt.channel = channel;
        pkt.access_addr = access_addr;
        pkt.rssi_dbm = rssi_dbm;
        pkt.crc = crc;
        pkt.pdu_len = pdu.len() as u16;
        pkt.pdu[..pdu.len()].copy_from_slice(pdu);
        Ok(pkt)
    }

    /// The valid PDU bytes.
    pub fn pdu(&self) -> &[u8] {
        let n = (self.pdu_len as usize).min(SNIFF_PDU_CAP);
        &self.pdu[..n]
    }
}

impl Default for SniffPacket {
    fn default() -> Self {
        Self::EMPTY
    }
}

/// Fixed-capacity FIFO that discards the oldest packet when full.
///
/// Invariant: `pushed == popped + dropped + len()`.
pub struct SniffRing<const CAP: usize = 32> {
    slots: [SniffPacket; CAP],
    head: usize,
    len: usize,
    pushed: u64,
    popped: u64,
    dropped: u64,
}

impl<const CAP: usize> SniffRing<CAP> {
    /// An empty ring. Place it in a `static` or otherwise keep it off small stacks: it holds
    /// `CAP` full packets inline.
    pub const fn new() -> Self {
        Self {
            slots: [SniffPacket::EMPTY; CAP],
            head: 0,
            len: 0,
            pushed: 0,
            popped: 0,
            dropped: 0,
        }
    }

    pub const fn capacity(&self) -> usize {
        CAP
    }

    pub const fn len(&self) -> usize {
        self.len
    }

    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub const fn pushed(&self) -> u64 {
        self.pushed
    }

    pub const fn popped(&self) -> u64 {
        self.popped
    }

    pub const fn dropped(&self) -> u64 {
        self.dropped
    }

    /// Append `pkt`. Returns `true` when the oldest packet was dropped to make room.
    /// A zero-capacity ring drops every packet.
    pub fn push(&mut self, pkt: &SniffPacket) -> bool {
        self.pushed = self.pushed.wrapping_add(1);
        if CAP == 0 {
            self.dropped = self.dropped.wrapping_add(1);
            return true;
        }
        let mut overwrote = false;
        if self.len == CAP {
            self.head = (self.head + 1) % CAP;
            self.len -= 1;
            self.dropped = self.dropped.wrapping_add(1);
            overwrote = true;
        }
        let tail = (self.head + self.len) % CAP;
        self.slots[tail] = *pkt;
        self.len += 1;
        overwrote
    }

    /// Oldest packet, if any.
    pub fn peek(&self) -> Option<&SniffPacket> {
        if self.len == 0 {
            None
        } else {
            Some(&self.slots[self.head])
        }
    }

    /// Copy the oldest packet into `out` and remove it. Returns `false` when empty.
    pub fn pop_into(&mut self, out: &mut SniffPacket) -> bool {
        if self.len == 0 {
            return false;
        }
        *out = self.slots[self.head];
        self.head = (self.head + 1) % CAP;
        self.len -= 1;
        self.popped = self.popped.wrapping_add(1);
        true
    }

    /// Discard everything queued, counting it as popped.
    pub fn clear(&mut self) {
        self.popped = self.popped.wrapping_add(self.len as u64);
        self.head = 0;
        self.len = 0;
    }
}

impl<const CAP: usize> Default for SniffRing<CAP> {
    fn default() -> Self {
        Self::new()
    }
}

// ---------------------------------------------------------------------------------------------
// PDU decoder
// ---------------------------------------------------------------------------------------------

/// Advertising channel PDU types.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdvPduType {
    AdvInd,
    AdvDirectInd,
    AdvNonconnInd,
    ScanReq,
    ScanRsp,
    ConnectInd,
    AdvScanInd,
    AdvExtInd,
}

impl AdvPduType {
    pub const fn from_u8(value: u8) -> Option<Self> {
        match value {
            0 => Some(Self::AdvInd),
            1 => Some(Self::AdvDirectInd),
            2 => Some(Self::AdvNonconnInd),
            3 => Some(Self::ScanReq),
            4 => Some(Self::ScanRsp),
            5 => Some(Self::ConnectInd),
            6 => Some(Self::AdvScanInd),
            7 => Some(Self::AdvExtInd),
            _ => None,
        }
    }
}

/// `LLData` of a `CONNECT_IND`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConnectParams {
    pub access_addr: u32,
    pub crc_init: u32,
    pub win_size: u8,
    pub win_offset: u16,
    pub interval: u16,
    pub latency: u16,
    pub timeout: u16,
    pub channel_map: [u8; 5],
    pub hop: u8,
    pub sca: u8,
}

/// Decoded advertising channel PDU. Addresses are in over-the-air (least significant byte
/// first) order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecodedAdv {
    pub pdu_type: AdvPduType,
    pub ch_sel: bool,
    pub tx_add_random: bool,
    pub rx_add_random: bool,
    /// Payload length from the header.
    pub len: u8,
    /// First address: `AdvA` (or `ScanA` / `InitA` for `SCAN_REQ` / `CONNECT_IND`). All zero for
    /// `ADV_EXT_IND`.
    pub addr: [u8; 6],
    /// Second address: `InitA` for `ADV_DIRECT_IND`, `AdvA` for `SCAN_REQ` / `CONNECT_IND`.
    pub peer_addr: Option<[u8; 6]>,
    /// Offset of any trailing advertising data (`AdvData` / `ScanRspData`) within the PDU.
    pub data_offset: u8,
    pub connect: Option<ConnectParams>,
}

/// Data channel PDU kinds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DataKind {
    /// `LLID 1` with no payload.
    Empty,
    /// `LLID 1` continuation fragment.
    L2capCont,
    /// `LLID 2` start fragment with the L2CAP basic header.
    L2capStart { l2cap_len: u16, cid: u16 },
    /// `LLID 3` with the LL control opcode.
    LlControl { opcode: u8 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecodedData {
    pub kind: DataKind,
    pub llid: u8,
    pub nesn: bool,
    pub sn: bool,
    pub md: bool,
    pub len: u8,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DecodedLlPdu {
    Adv(DecodedAdv),
    Data(DecodedData),
}

fn read_addr(pdu: &[u8], at: usize) -> [u8; 6] {
    let mut a = [0u8; 6];
    a.copy_from_slice(&pdu[at..at + 6]);
    a
}

fn le16(pdu: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([pdu[at], pdu[at + 1]])
}

/// Decode a de-whitened link-layer PDU (header and payload, no access address or CRC).
///
/// `channel` must be a valid BLE channel. A PDU captured with `access_addr ==`
/// [`BLE_ADV_ACCESS_ADDRESS`] is decoded as an advertising PDU, anything else as a data PDU.
pub fn decode_ll_pdu(channel: u8, access_addr: u32, pdu: &[u8]) -> Result<DecodedLlPdu, SniffError> {
    if channel > 39 {
        return Err(SniffError::InvalidChannel);
    }
    if pdu.len() < 2 {
        return Err(SniffError::Truncated);
    }
    if pdu.len() > MAX_LL_PDU_LEN {
        return Err(SniffError::PduTooLong);
    }
    if pdu[1] as usize != pdu.len() - 2 {
        return Err(SniffError::LengthMismatch);
    }
    if access_addr == BLE_ADV_ACCESS_ADDRESS {
        decode_adv(pdu).map(DecodedLlPdu::Adv)
    } else {
        decode_data(pdu).map(DecodedLlPdu::Data)
    }
}

fn decode_adv(pdu: &[u8]) -> Result<DecodedAdv, SniffError> {
    let raw_type = pdu[0] & 0x0F;
    let pdu_type = AdvPduType::from_u8(raw_type).ok_or(SniffError::UnsupportedPduType(raw_type))?;
    let len = pdu[1];
    let n = len as usize;
    let mut out = DecodedAdv {
        pdu_type,
        ch_sel: pdu[0] & 0x20 != 0 && matches!(pdu_type, AdvPduType::AdvInd | AdvPduType::ConnectInd),
        tx_add_random: pdu[0] & 0x40 != 0,
        rx_add_random: pdu[0] & 0x80 != 0,
        len,
        addr: [0; 6],
        peer_addr: None,
        data_offset: 2,
        connect: None,
    };
    match pdu_type {
        AdvPduType::AdvInd
        | AdvPduType::AdvNonconnInd
        | AdvPduType::ScanRsp
        | AdvPduType::AdvScanInd => {
            // Legacy payloads are 6 to 37 bytes.
            if !(6..=37).contains(&n) {
                return Err(SniffError::InvalidPayloadLength);
            }
            out.addr = read_addr(pdu, 2);
            out.data_offset = 8;
        }
        AdvPduType::AdvDirectInd | AdvPduType::ScanReq => {
            if n != 12 {
                return Err(SniffError::InvalidPayloadLength);
            }
            out.addr = read_addr(pdu, 2);
            out.peer_addr = Some(read_addr(pdu, 8));
            out.data_offset = 14;
        }
        AdvPduType::ConnectInd => {
            if n != 34 {
                return Err(SniffError::InvalidPayloadLength);
            }
            out.addr = read_addr(pdu, 2);
            out.peer_addr = Some(read_addr(pdu, 8));
            let ll = &pdu[14..];
            let mut channel_map = [0u8; 5];
            channel_map.copy_from_slice(&ll[16..21]);
            out.connect = Some(ConnectParams {
                access_addr: u32::from_le_bytes([ll[0], ll[1], ll[2], ll[3]]),
                crc_init: u32::from_le_bytes([ll[4], ll[5], ll[6], 0]),
                win_size: ll[7],
                win_offset: le16(ll, 8),
                interval: le16(ll, 10),
                latency: le16(ll, 12),
                timeout: le16(ll, 14),
                channel_map,
                hop: ll[21] & 0x1F,
                sca: ll[21] >> 5,
            });
            out.data_offset = 36;
        }
        AdvPduType::AdvExtInd => {
            // Extended header length and advertising mode occupy the first payload byte.
            if n < 1 {
                return Err(SniffError::InvalidPayloadLength);
            }
        }
    }
    Ok(out)
}

fn decode_data(pdu: &[u8]) -> Result<DecodedData, SniffError> {
    let llid = pdu[0] & 0x03;
    let len = pdu[1];
    let n = len as usize;
    let kind = match llid {
        0 => return Err(SniffError::InvalidLlid),
        1 => {
            if n == 0 {
                DataKind::Empty
            } else {
                DataKind::L2capCont
            }
        }
        2 => {
            if n < 4 {
                return Err(SniffError::Truncated);
            }
            DataKind::L2capStart {
                l2cap_len: le16(pdu, 2),
                cid: le16(pdu, 4),
            }
        }
        _ => {
            if n < 1 {
                return Err(SniffError::Truncated);
            }
            DataKind::LlControl { opcode: pdu[2] }
        }
    };
    Ok(DecodedData {
        kind,
        llid,
        nesn: pdu[0] & 0x04 != 0,
        sn: pdu[0] & 0x08 != 0,
        md: pdu[0] & 0x10 != 0,
        len,
    })
}

// ---------------------------------------------------------------------------------------------
// PCAPNG export
// ---------------------------------------------------------------------------------------------

/// Map a BLE logical channel to the Wireshark RF channel `(frequency_mhz - 2402) / 2`.
pub const fn ble_chan_to_rf_chan(ble_ch: u8) -> Result<u8, SniffError> {
    match ble_ch {
        37 => Ok(0),
        0..=10 => Ok(ble_ch + 1),
        38 => Ok(12),
        11..=36 => Ok(ble_ch + 2),
        39 => Ok(39),
        _ => Err(SniffError::InvalidChannel),
    }
}

fn put_u16(out: &mut [u8], at: usize, v: u16) {
    out[at..at + 2].copy_from_slice(&v.to_le_bytes());
}

fn put_u32(out: &mut [u8], at: usize, v: u32) {
    out[at..at + 4].copy_from_slice(&v.to_le_bytes());
}

/// Write a PCAPNG section header block followed by one interface description block
/// (`DLT 256`, snapshot length 512, default microsecond timestamps). Returns the bytes written
/// (always 48).
pub fn write_pcapng_header(out: &mut [u8]) -> Result<usize, SniffError> {
    const TOTAL: usize = PCAPNG_SHB_LEN + PCAPNG_IDB_LEN;
    if out.len() < TOTAL {
        return Err(SniffError::BufferTooSmall);
    }
    // Section header block.
    put_u32(out, 0, 0x0A0D_0D0A);
    put_u32(out, 4, PCAPNG_SHB_LEN as u32);
    put_u32(out, 8, 0x1A2B_3C4D);
    put_u16(out, 12, 1); // major
    put_u16(out, 14, 0); // minor
    out[16..24].copy_from_slice(&u64::MAX.to_le_bytes()); // section length unknown
    put_u32(out, 24, PCAPNG_SHB_LEN as u32);
    // Interface description block.
    let b = PCAPNG_SHB_LEN;
    put_u32(out, b, 0x0000_0001);
    put_u32(out, b + 4, PCAPNG_IDB_LEN as u32);
    put_u16(out, b + 8, DLT_BLUETOOTH_LE_LL_WITH_PHDR);
    put_u16(out, b + 10, 0);
    put_u32(out, b + 12, PCAPNG_SNAP_LEN);
    put_u32(out, b + 16, PCAPNG_IDB_LEN as u32);
    Ok(TOTAL)
}

/// Write one enhanced packet block for `pkt`. Returns the bytes written.
///
/// The packet data is the ten byte `pcap_bluetooth_le_ll_header`, the access address, the PDU and
/// the CRC, zero padded to a 32-bit boundary. The `CRC checked/valid` Wireshark flags follow
/// `pkt.flags`.
pub fn write_pcapng_epb(pkt: &SniffPacket, out: &mut [u8]) -> Result<usize, SniffError> {
    let rf_channel = ble_chan_to_rf_chan(pkt.channel)?;
    let pdu = pkt.pdu();
    let data_len = 10 + 4 + pdu.len() + 3;
    let padded = (data_len + 3) & !3;
    let total = 32 + padded;
    if out.len() < total {
        return Err(SniffError::BufferTooSmall);
    }
    let mut flags = PHDR_FLAG_DEWHITENED | PHDR_FLAG_SIGNAL_VALID | PHDR_FLAG_REF_AA_VALID;
    if pkt.flags & SNIFF_FLAG_CRC_CHECKED != 0 {
        flags |= PHDR_FLAG_CRC_CHECKED;
        if pkt.flags & SNIFF_FLAG_CRC_OK != 0 {
            flags |= PHDR_FLAG_CRC_VALID;
        }
    }

    put_u32(out, 0, 0x0000_0006);
    put_u32(out, 4, total as u32);
    put_u32(out, 8, 0); // interface 0
    put_u32(out, 12, (pkt.timestamp_us >> 32) as u32);
    put_u32(out, 16, pkt.timestamp_us as u32);
    put_u32(out, 20, data_len as u32);
    put_u32(out, 24, data_len as u32);
    // pcap_bluetooth_le_ll_header
    out[28] = rf_channel;
    out[29] = pkt.rssi_dbm as u8;
    out[30] = (-128i8) as u8; // noise power unknown
    out[31] = 0; // access address offences
    put_u32(out, 32, pkt.access_addr); // reference access address
    put_u16(out, 36, flags);
    // Link-layer packet.
    put_u32(out, 38, pkt.access_addr);
    out[42..42 + pdu.len()].copy_from_slice(pdu);
    let crc_at = 42 + pdu.len();
    out[crc_at..crc_at + 3].copy_from_slice(&pkt.crc);
    for b in &mut out[28 + data_len..28 + padded] {
        *b = 0;
    }
    put_u32(out, 28 + padded, total as u32);
    Ok(total)
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;

    fn adv_ind(len_payload: usize) -> std::vec::Vec<u8> {
        let mut v = std::vec![0x40, len_payload as u8];
        v.extend((0..len_payload).map(|i| i as u8 + 0x10));
        v
    }

    #[test]
    fn crc_matches_catalogue_check_value() {
        // CRC-24/BLE check value (preset 0x555555, reflected in and out).
        let crc = crc24_ble(0x55_5555, b"123456789");
        assert_eq!(crc, [0x56, 0x5A, 0xC2]);
        assert!(verify_crc24_ble(0x55_5555, b"123456789", &crc));
    }

    #[test]
    fn crc_depends_on_seed() {
        assert_ne!(crc24_ble(0x55_5555, b"abc"), crc24_ble(0x12_3456, b"abc"));
        // The preset is masked to 24 bits.
        assert_eq!(crc24_ble(0xFF55_5555, b"abc"), crc24_ble(0x55_5555, b"abc"));
    }

    #[test]
    fn crc_detects_every_single_bit_flip() {
        let pdu = adv_ind(20);
        let crc = crc24_ble(BLE_ADV_CRC_INIT, &pdu);
        for byte in 0..pdu.len() {
            for bit in 0..8 {
                let mut bad = pdu.clone();
                bad[byte] ^= 1 << bit;
                assert!(!verify_crc24_ble(BLE_ADV_CRC_INIT, &bad, &crc));
            }
        }
        for byte in 0..3 {
            for bit in 0..8 {
                let mut bad = crc;
                bad[byte] ^= 1 << bit;
                assert!(!verify_crc24_ble(BLE_ADV_CRC_INIT, &pdu, &bad));
            }
        }
    }

    #[test]
    fn whitening_is_an_involution_and_channel_specific() {
        let original: std::vec::Vec<u8> = (0..64u8).collect();
        for ch in 0..40u8 {
            let mut buf = original.clone();
            ble_whiten_inplace(ch, &mut buf);
            assert_ne!(buf, original);
            ble_whiten_inplace(ch, &mut buf);
            assert_eq!(buf, original);
        }
        let mut a = [0u8; 16];
        let mut b = [0u8; 16];
        ble_whiten_inplace(37, &mut a);
        ble_whiten_inplace(38, &mut b);
        assert_ne!(a, b);
    }

    #[test]
    fn whitening_sequence_has_period_127() {
        let mut buf = [0u8; 40];
        ble_whiten_inplace(37, &mut buf);
        let bit = |i: usize| (buf[i / 8] >> (i % 8)) & 1;
        for i in 0..(40 * 8 - 127) {
            assert_eq!(bit(i), bit(i + 127));
        }
    }

    #[test]
    fn promisc_cs_programs_words_and_validates() {
        let mut cs = ControlStruct::default();
        configure_promisc_cs(&mut cs, 3, 37, BLE_ADV_ACCESS_ADDRESS, BLE_ADV_CRC_INIT, 0x100)
            .unwrap();
        assert_eq!(cs.read_word(6), 0xBED6);
        assert_eq!(cs.read_word(7), 0x8E89);
        assert_eq!(cs.read_word(8), 0x5555);
        assert_eq!(cs.read_word(9), 0x0055);
        assert_eq!(cs.read_word(11), 0x8025);
        assert_eq!(cs.read_word(13), 0x8100);
        assert_eq!(cs.read_word(1) & 0x1F, 3);
        assert_eq!(
            configure_promisc_cs(&mut cs, 0, 40, 0, 0, 1),
            Err(SniffError::InvalidChannel)
        );
        assert_eq!(
            configure_promisc_cs(&mut cs, EM_CS_COUNT as u8, 1, 0, 0, 1),
            Err(SniffError::InvalidCsIndex)
        );
        assert_eq!(
            configure_promisc_cs(&mut cs, 0, 1, 0, 0, 0),
            Err(SniffError::InvalidArg)
        );
    }

    fn pkt(seq: u8) -> SniffPacket {
        SniffPacket::new(seq as u64, 37, BLE_ADV_ACCESS_ADDRESS, -50, &[seq, 0], [seq; 3]).unwrap()
    }

    #[test]
    fn ring_drops_oldest_and_keeps_invariant() {
        let mut ring: std::boxed::Box<SniffRing<4>> = std::boxed::Box::default();
        let mut out = SniffPacket::EMPTY;
        assert!(!ring.pop_into(&mut out));
        for i in 0..10u8 {
            let dropped = ring.push(&pkt(i));
            assert_eq!(dropped, i >= 4);
            assert_eq!(ring.pushed(), ring.popped() + ring.dropped() + ring.len() as u64);
        }
        assert_eq!(ring.len(), 4);
        assert_eq!(ring.dropped(), 6);
        assert_eq!(ring.peek().unwrap().pdu[0], 6);
        for expect in 6..10u8 {
            assert!(ring.pop_into(&mut out));
            assert_eq!(out.pdu[0], expect);
            assert_eq!(ring.pushed(), ring.popped() + ring.dropped() + ring.len() as u64);
        }
        assert!(ring.is_empty());
        ring.push(&pkt(1));
        ring.clear();
        assert_eq!(ring.pushed(), ring.popped() + ring.dropped() + ring.len() as u64);
    }

    #[test]
    fn zero_capacity_ring_drops_everything() {
        let mut ring: SniffRing<0> = SniffRing::new();
        assert!(ring.push(&pkt(0)));
        assert_eq!(ring.pushed(), ring.dropped());
        assert!(ring.is_empty());
    }

    #[test]
    fn packet_rejects_oversize_and_bad_channel() {
        let big = [0u8; SNIFF_PDU_CAP + 1];
        assert_eq!(
            SniffPacket::new(0, 0, 0, 0, &big, [0; 3]).unwrap_err(),
            SniffError::PduTooLong
        );
        assert_eq!(
            SniffPacket::new(0, 40, 0, 0, &[], [0; 3]).unwrap_err(),
            SniffError::InvalidChannel
        );
    }

    #[test]
    fn decodes_adv_ind() {
        let mut pdu = std::vec![0x60, 9, 1, 2, 3, 4, 5, 6, 0xAA, 0xBB, 0xCC];
        pdu[0] |= 0x00;
        let d = decode_ll_pdu(37, BLE_ADV_ACCESS_ADDRESS, &pdu).unwrap();
        match d {
            DecodedLlPdu::Adv(a) => {
                assert_eq!(a.pdu_type, AdvPduType::AdvInd);
                assert!(a.tx_add_random);
                assert!(a.ch_sel);
                assert!(!a.rx_add_random);
                assert_eq!(a.addr, [1, 2, 3, 4, 5, 6]);
                assert_eq!(a.data_offset, 8);
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn decodes_all_adv_types_and_rejects_bad_lengths() {
        for (ty, len, ok) in [
            (0u8, 6usize, true),
            (0, 5, false),
            (0, 38, false),
            (1, 12, true),
            (1, 11, false),
            (2, 10, true),
            (3, 12, true),
            (3, 13, false),
            (4, 37, true),
            (5, 34, true),
            (5, 33, false),
            (6, 6, true),
            (7, 1, true),
            (7, 0, false),
            (8, 6, false),
            (15, 6, false),
        ] {
            let mut pdu = std::vec![ty, len as u8];
            pdu.resize(2 + len, 0);
            let r = decode_ll_pdu(38, BLE_ADV_ACCESS_ADDRESS, &pdu);
            assert_eq!(r.is_ok(), ok, "type {ty} len {len}: {r:?}");
        }
        assert_eq!(
            decode_ll_pdu(38, BLE_ADV_ACCESS_ADDRESS, &[8, 0]),
            Err(SniffError::UnsupportedPduType(8))
        );
    }

    #[test]
    fn decodes_connect_ind() {
        let mut pdu = std::vec![0x25, 34];
        pdu.extend([0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6]); // InitA
        pdu.extend([0xB1, 0xB2, 0xB3, 0xB4, 0xB5, 0xB6]); // AdvA
        pdu.extend([0x78, 0x56, 0x34, 0x12]); // AA
        pdu.extend([0x01, 0x02, 0x03]); // CRCInit
        pdu.push(3); // WinSize
        pdu.extend([4, 0]); // WinOffset
        pdu.extend([24, 0]); // Interval
        pdu.extend([0, 0]); // Latency
        pdu.extend([100, 0]); // Timeout
        pdu.extend([0xFF, 0xFF, 0xFF, 0xFF, 0x1F]); // ChM
        pdu.push(0x47); // Hop 7, SCA 2
        let DecodedLlPdu::Adv(a) = decode_ll_pdu(37, BLE_ADV_ACCESS_ADDRESS, &pdu).unwrap() else {
            panic!("expected advertising PDU");
        };
        let c = a.connect.unwrap();
        assert_eq!(a.addr, [0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6]);
        assert_eq!(a.peer_addr, Some([0xB1, 0xB2, 0xB3, 0xB4, 0xB5, 0xB6]));
        assert_eq!(c.access_addr, 0x1234_5678);
        assert_eq!(c.crc_init, 0x03_0201);
        assert_eq!((c.win_size, c.win_offset, c.interval), (3, 4, 24));
        assert_eq!(c.timeout, 100);
        assert_eq!(c.channel_map, [0xFF, 0xFF, 0xFF, 0xFF, 0x1F]);
        assert_eq!((c.hop, c.sca), (7, 2));
    }

    #[test]
    fn decodes_data_pdus() {
        let aa = 0x1234_5678;
        let DecodedLlPdu::Data(d) = decode_ll_pdu(5, aa, &[0x01, 0]).unwrap() else { panic!() };
        assert_eq!(d.kind, DataKind::Empty);
        let DecodedLlPdu::Data(d) = decode_ll_pdu(5, aa, &[0x1D, 2, 9, 9]).unwrap() else { panic!() };
        assert_eq!(d.kind, DataKind::L2capCont);
        assert!(d.nesn && d.sn && d.md);
        let start = [0x02, 6, 0x02, 0x00, 0x04, 0x00, 0xAA, 0xBB];
        let DecodedLlPdu::Data(d) = decode_ll_pdu(5, aa, &start).unwrap() else { panic!() };
        assert_eq!(d.kind, DataKind::L2capStart { l2cap_len: 2, cid: 4 });
        let DecodedLlPdu::Data(d) = decode_ll_pdu(5, aa, &[0x03, 2, 0x0C, 0x01]).unwrap() else {
            panic!()
        };
        assert_eq!(d.kind, DataKind::LlControl { opcode: 0x0C });
        assert_eq!(decode_ll_pdu(5, aa, &[0x00, 0]), Err(SniffError::InvalidLlid));
        assert_eq!(decode_ll_pdu(5, aa, &[0x02, 2, 1, 2]), Err(SniffError::Truncated));
        assert_eq!(decode_ll_pdu(5, aa, &[0x03, 0]), Err(SniffError::Truncated));
    }

    #[test]
    fn rejects_length_mismatch_and_bad_input() {
        let aa = 0x1234_5678;
        assert_eq!(decode_ll_pdu(5, aa, &[0x01]), Err(SniffError::Truncated));
        assert_eq!(decode_ll_pdu(5, aa, &[]), Err(SniffError::Truncated));
        assert_eq!(decode_ll_pdu(5, aa, &[0x01, 1]), Err(SniffError::LengthMismatch));
        assert_eq!(decode_ll_pdu(5, aa, &[0x01, 0, 0]), Err(SniffError::LengthMismatch));
        assert_eq!(decode_ll_pdu(40, aa, &[0x01, 0]), Err(SniffError::InvalidChannel));
        let long = [0u8; MAX_LL_PDU_LEN + 1];
        assert_eq!(decode_ll_pdu(5, aa, &long), Err(SniffError::PduTooLong));
    }

    #[test]
    fn channel_mapping() {
        assert_eq!(ble_chan_to_rf_chan(37), Ok(0));
        assert_eq!(ble_chan_to_rf_chan(0), Ok(1));
        assert_eq!(ble_chan_to_rf_chan(10), Ok(11));
        assert_eq!(ble_chan_to_rf_chan(38), Ok(12));
        assert_eq!(ble_chan_to_rf_chan(11), Ok(13));
        assert_eq!(ble_chan_to_rf_chan(36), Ok(38));
        assert_eq!(ble_chan_to_rf_chan(39), Ok(39));
        assert_eq!(ble_chan_to_rf_chan(40), Err(SniffError::InvalidChannel));
        // Bijection onto 0..=39.
        let mut seen = [false; 40];
        for ch in 0..40u8 {
            seen[ble_chan_to_rf_chan(ch).unwrap() as usize] = true;
        }
        assert!(seen.iter().all(|&s| s));
    }

    #[test]
    fn pcapng_header_layout() {
        let mut buf = [0u8; 64];
        assert_eq!(write_pcapng_header(&mut buf[..47]), Err(SniffError::BufferTooSmall));
        let n = write_pcapng_header(&mut buf).unwrap();
        assert_eq!(n, 48);
        assert_eq!(&buf[0..4], &[0x0A, 0x0D, 0x0D, 0x0A]);
        assert_eq!(&buf[8..12], &0x1A2B_3C4Du32.to_le_bytes());
        assert_eq!(&buf[12..16], &[1, 0, 0, 0]);
        assert_eq!(&buf[24..28], &28u32.to_le_bytes());
        assert_eq!(&buf[28..32], &1u32.to_le_bytes());
        assert_eq!(&buf[36..38], &256u16.to_le_bytes());
        assert_eq!(&buf[40..44], &512u32.to_le_bytes());
        assert_eq!(&buf[44..48], &20u32.to_le_bytes());
    }

    #[test]
    fn pcapng_epb_layout_and_padding() {
        for pdu_len in [2usize, 3, 4, 5, 20] {
            let pdu: std::vec::Vec<u8> = (0..pdu_len as u8).collect();
            let mut p = SniffPacket::new(0x1_0000_0002, 38, BLE_ADV_ACCESS_ADDRESS, -61, &pdu, [7, 8, 9])
                .unwrap();
            p.flags = SNIFF_FLAG_CRC_CHECKED | SNIFF_FLAG_CRC_OK;
            let mut buf = [0xEEu8; 128];
            let n = write_pcapng_epb(&p, &mut buf).unwrap();
            assert_eq!(n % 4, 0);
            let data_len = 10 + 4 + pdu_len + 3;
            assert_eq!(n, 32 + ((data_len + 3) & !3));
            assert_eq!(&buf[0..4], &6u32.to_le_bytes());
            assert_eq!(&buf[4..8], &(n as u32).to_le_bytes());
            assert_eq!(&buf[n - 4..n], &(n as u32).to_le_bytes());
            assert_eq!(&buf[12..16], &1u32.to_le_bytes()); // ts high
            assert_eq!(&buf[16..20], &2u32.to_le_bytes()); // ts low
            assert_eq!(&buf[20..24], &(data_len as u32).to_le_bytes());
            assert_eq!(buf[28], 12); // channel 38
            assert_eq!(buf[29] as i8, -61);
            assert_eq!(buf[30] as i8, -128);
            assert_eq!(&buf[32..36], &BLE_ADV_ACCESS_ADDRESS.to_le_bytes());
            let flags = u16::from_le_bytes([buf[36], buf[37]]);
            assert_eq!(flags & (PHDR_FLAG_CRC_CHECKED | PHDR_FLAG_CRC_VALID), 0x0C00);
            assert_eq!(&buf[38..42], &BLE_ADV_ACCESS_ADDRESS.to_le_bytes());
            assert_eq!(&buf[42..42 + pdu_len], &pdu[..]);
            assert_eq!(&buf[42 + pdu_len..45 + pdu_len], &[7, 8, 9]);
            for b in &buf[28 + data_len..n - 4] {
                assert_eq!(*b, 0);
            }
            assert_eq!(buf[n], 0xEE, "must not write past the block");
        }
    }

    #[test]
    fn pcapng_epb_errors() {
        let p = pkt(1);
        let mut small = [0u8; 8];
        assert_eq!(write_pcapng_epb(&p, &mut small), Err(SniffError::BufferTooSmall));
        let mut bad = p;
        bad.channel = 41;
        let mut buf = [0u8; 128];
        assert_eq!(write_pcapng_epb(&bad, &mut buf), Err(SniffError::InvalidChannel));
        let mut unchecked = p;
        unchecked.flags = 0;
        write_pcapng_epb(&unchecked, &mut buf).unwrap();
        let flags = u16::from_le_bytes([buf[36], buf[37]]);
        assert_eq!(flags & (PHDR_FLAG_CRC_CHECKED | PHDR_FLAG_CRC_VALID), 0);
    }
}
