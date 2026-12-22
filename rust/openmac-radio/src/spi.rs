//! SPI transport trait and a zero-heap register-level chip simulator.

use crate::RadioError;

/// Blocking SPI transport plus the reset and BUSY lines the radios need.
pub trait SpiBus {
    /// Full-duplex transfer: chip-select is asserted for the whole of `tx`.
    /// `rx` must be the same length as `tx`.
    fn transfer(&mut self, tx: &[u8], rx: &mut [u8]) -> Result<(), RadioError>;
    /// Write-only transfer.
    fn write(&mut self, tx: &[u8]) -> Result<(), RadioError>;
    /// Drives the reset line (`true` = held in reset).
    fn set_reset(&mut self, asserted: bool) -> Result<(), RadioError>;
    /// Reads the BUSY line (SX126x / SX1280). Chips without one return `false`.
    fn is_busy(&self) -> bool;
    /// Blocks for at least `us` microseconds.
    fn delay_us(&mut self, us: u32);
    /// Free-running microsecond counter used to stamp received packets.
    fn now_us(&self) -> u32 {
        0
    }
}

/// Polls BUSY with a bounded wait (about 100 ms), as the SX126x and SX1280 require.
pub(crate) fn wait_not_busy<B: SpiBus>(bus: &mut B) -> Result<(), RadioError> {
    for _ in 0..1_000 {
        if !bus.is_busy() {
            return Ok(());
        }
        bus.delay_us(100);
    }
    Err(RadioError::Timeout)
}

/// Which chip family the mock imitates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MockChipKind {
    /// SX1276/77/78/79 (register, LoRa + FSK/OOK).
    Sx1276,
    /// SX1262/68 (opcode commands).
    Sx1262,
    /// SX1280 (opcode commands).
    Sx1280,
    /// CC1101 (header-byte registers and strobes).
    Cc1101,
}

/// A logged SPI transaction: total length and first eight bytes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SpiTxn {
    /// Total transaction length.
    pub len: u8,
    /// Leading bytes (zero padded).
    pub head: [u8; 8],
}

const TXN_LOG: usize = 32;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Cmd {
    WriteReg,
    ReadReg,
    WriteBuf,
    ReadBuf,
    GetIrq,
    ClrIrq,
    GetRxBufStatus,
    GetPktStatus,
    GetRssiInst,
    SetTx,
    Other,
}

fn decode(chip: MockChipKind, op: u8) -> Cmd {
    match (chip, op) {
        (MockChipKind::Sx1262, 0x0D) | (MockChipKind::Sx1280, 0x18) => Cmd::WriteReg,
        (MockChipKind::Sx1262, 0x1D) | (MockChipKind::Sx1280, 0x19) => Cmd::ReadReg,
        (MockChipKind::Sx1262, 0x0E) | (MockChipKind::Sx1280, 0x1A) => Cmd::WriteBuf,
        (MockChipKind::Sx1262, 0x1E) | (MockChipKind::Sx1280, 0x1B) => Cmd::ReadBuf,
        (MockChipKind::Sx1262, 0x12) | (MockChipKind::Sx1280, 0x15) => Cmd::GetIrq,
        (MockChipKind::Sx1262, 0x02) | (MockChipKind::Sx1280, 0x97) => Cmd::ClrIrq,
        (MockChipKind::Sx1262, 0x13) | (MockChipKind::Sx1280, 0x17) => Cmd::GetRxBufStatus,
        (MockChipKind::Sx1262, 0x14) | (MockChipKind::Sx1280, 0x1D) => Cmd::GetPktStatus,
        (MockChipKind::Sx1262, 0x15) | (MockChipKind::Sx1280, 0x1F) => Cmd::GetRssiInst,
        (_, 0x83) => Cmd::SetTx,
        _ => Cmd::Other,
    }
}

/// Zero-heap register, command and FIFO simulator for host tests.
///
/// It models just enough of each chip for the drivers: register files, FIFOs,
/// command opcodes, IRQ flags, and the chip-ID register. Fault injection covers a
/// stuck BUSY line, a wrong chip ID and a transmit that never completes.
/// SX126x/SX1280 16-bit register addresses are folded into `regs` with `& 0x3FF`.
#[derive(Debug, Clone)]
pub struct MockSpiBus {
    /// Chip being imitated.
    pub chip: MockChipKind,
    /// Register file.
    pub regs: [u8; 1024],
    /// Receive FIFO / data buffer.
    pub rx_fifo: [u8; 256],
    /// Transmit FIFO / data buffer.
    pub tx_fifo: [u8; 256],
    /// Ring of the most recent transactions.
    pub txn_log: [SpiTxn; TXN_LOG],
    /// Total transactions seen (not capped).
    pub txn_count: u32,
    /// Holds BUSY high forever.
    pub busy_stuck: bool,
    /// Overrides the chip-ID byte when set.
    pub bad_version: Option<u8>,
    /// A transmit never completes (no TxDone).
    pub tx_stuck: bool,
    /// Current reset line state.
    pub reset_asserted: bool,
    /// Number of reset assertions.
    pub reset_pulses: u32,
    /// Accumulated `delay_us` time.
    pub elapsed_us: u32,
    /// Valid bytes loaded in `rx_fifo` for FIFO-queue style reads.
    pub rx_len: usize,
    rx_pos: usize,
    /// Valid bytes written to `tx_fifo`.
    pub tx_len: usize,
    /// Number of completed transmissions.
    pub tx_count: u32,
    /// Command chips: IRQ status register.
    pub irq_status: u16,
    /// Command chips: reported received payload length.
    pub rx_payload_len: u8,
    /// Command chips: reported receive buffer start offset.
    pub rx_start_ptr: u8,
    /// Command chips: packet status bytes.
    pub pkt_status: [u8; 3],
    /// Command chips: instantaneous RSSI byte.
    pub rssi_inst: u8,
    /// CC1101: simulated RX FIFO overflow state.
    pub rx_overflow: bool,
}

impl MockSpiBus {
    /// Creates a mock in its power-on state.
    pub fn new(chip: MockChipKind) -> Self {
        let mut m = Self {
            chip,
            regs: [0; 1024],
            rx_fifo: [0; 256],
            tx_fifo: [0; 256],
            txn_log: [SpiTxn::default(); TXN_LOG],
            txn_count: 0,
            busy_stuck: false,
            bad_version: None,
            tx_stuck: false,
            reset_asserted: false,
            reset_pulses: 0,
            elapsed_us: 0,
            rx_len: 0,
            rx_pos: 0,
            tx_len: 0,
            tx_count: 0,
            irq_status: 0,
            rx_payload_len: 0,
            rx_start_ptr: 0,
            pkt_status: [0; 3],
            rssi_inst: 0,
            rx_overflow: false,
        };
        m.power_on();
        m
    }

    fn power_on(&mut self) {
        self.regs = [0; 1024];
        match self.chip {
            MockChipKind::Sx1276 => {
                self.regs[0x01] = 0x09; // FSK, standby, LF
                self.regs[0x42] = 0x12;
            }
            MockChipKind::Sx1262 => {
                self.regs[0x340] = 0x14; // 0x0740 LoRa sync word MSB
                self.regs[0x341] = 0x24;
            }
            MockChipKind::Sx1280 => {
                self.regs[0x153] = 0xA9; // 0x0153 firmware version
                self.regs[0x154] = 0xB7;
            }
            MockChipKind::Cc1101 => {
                self.regs[0x30] = 0x00; // PARTNUM
                self.regs[0x31] = 0x14; // VERSION
                self.regs[0x35] = 0x01; // MARCSTATE idle
            }
        }
    }

    /// Loads `data` into the receive FIFO and resets the FIFO read position.
    pub fn load_rx(&mut self, data: &[u8]) {
        let n = data.len().min(self.rx_fifo.len());
        self.rx_fifo[..n].copy_from_slice(&data[..n]);
        self.rx_len = n;
        self.rx_pos = 0;
    }

    /// Recent transactions in order, oldest first, at most 32.
    pub fn log_len(&self) -> usize {
        (self.txn_count as usize).min(TXN_LOG)
    }

    /// Returns the `i`-th most recent logged transaction (`0` = newest).
    pub fn recent(&self, i: usize) -> Option<&SpiTxn> {
        if i >= self.log_len() {
            return None;
        }
        let idx = (self.txn_count as usize - 1 - i) % TXN_LOG;
        Some(&self.txn_log[idx])
    }

    /// True if any logged transaction starts with `first_byte`.
    pub fn saw_opcode(&self, first_byte: u8) -> bool {
        (0..self.log_len()).any(|i| self.recent(i).is_some_and(|t| t.head[0] == first_byte))
    }

    fn log(&mut self, tx: &[u8]) {
        let mut t = SpiTxn {
            len: tx.len().min(255) as u8,
            head: [0; 8],
        };
        let n = tx.len().min(8);
        t.head[..n].copy_from_slice(&tx[..n]);
        let idx = self.txn_count as usize % TXN_LOG;
        self.txn_log[idx] = t;
        self.txn_count = self.txn_count.wrapping_add(1);
    }

    fn id_reg_index(&self) -> usize {
        match self.chip {
            MockChipKind::Sx1276 => 0x42,
            MockChipKind::Sx1262 => 0x340,
            MockChipKind::Sx1280 => 0x153,
            MockChipKind::Cc1101 => 0x31,
        }
    }

    fn read_reg_value(&self, idx: usize) -> u8 {
        if idx == self.id_reg_index() {
            if let Some(v) = self.bad_version {
                return v;
            }
        }
        self.regs[idx & 0x3FF]
    }

    fn handle(&mut self, tx: &[u8], mut rx: Option<&mut [u8]>) {
        self.log(tx);
        if tx.is_empty() {
            return;
        }
        match self.chip {
            MockChipKind::Sx1276 => self.handle_sx127x(tx, &mut rx),
            MockChipKind::Sx1262 | MockChipKind::Sx1280 => self.handle_cmd(tx, &mut rx),
            MockChipKind::Cc1101 => self.handle_cc1101(tx, &mut rx),
        }
    }

    fn handle_sx127x(&mut self, tx: &[u8], rx: &mut Option<&mut [u8]>) {
        let write = tx[0] & 0x80 != 0;
        let mut addr = (tx[0] & 0x7F) as usize;
        for (i, &b) in tx.iter().enumerate().skip(1) {
            let lora = self.regs[0x01] & 0x80 != 0;
            if write {
                self.write127(addr, b, lora);
            } else {
                let v = self.read127(addr, lora);
                put(rx, i, v);
            }
            if addr != 0 {
                addr = (addr + 1) & 0x7F;
            }
        }
    }

    fn read127(&mut self, addr: usize, lora: bool) -> u8 {
        if addr == 0 {
            if lora {
                let ptr = self.regs[0x0D] as usize;
                self.regs[0x0D] = self.regs[0x0D].wrapping_add(1);
                return self.rx_fifo[ptr];
            }
            let v = self.rx_fifo[self.rx_pos & 0xFF];
            self.rx_pos += 1;
            return v;
        }
        self.read_reg_value(addr)
    }

    fn write127(&mut self, addr: usize, v: u8, lora: bool) {
        match addr {
            0 => {
                if lora {
                    let ptr = self.regs[0x0D] as usize;
                    self.regs[0x0D] = self.regs[0x0D].wrapping_add(1);
                    self.tx_fifo[ptr] = v;
                    self.tx_len = self.tx_len.max(ptr + 1);
                } else {
                    self.tx_fifo[self.tx_len & 0xFF] = v;
                    self.tx_len += 1;
                }
            }
            0x01 => {
                let mut nv = v;
                if v & 0x07 == 0x03 && !self.tx_stuck {
                    // Transmit completes immediately; the chip drops back to standby.
                    nv = (v & !0x07) | 0x01;
                    if v & 0x80 != 0 {
                        self.regs[0x12] |= 0x08; // TxDone
                    } else {
                        self.regs[0x3F] |= 0x08; // PacketSent
                    }
                    self.tx_count += 1;
                }
                self.regs[0x01] = nv;
            }
            0x12 if lora => self.regs[0x12] &= !v,
            0x3F if !lora => {}
            _ => self.regs[addr] = v,
        }
    }

    fn handle_cmd(&mut self, tx: &[u8], rx: &mut Option<&mut [u8]>) {
        let cmd = decode(self.chip, tx[0]);
        for i in 0..tx.len() {
            put(rx, i, if i == 0 { 0 } else { 0x22 });
        }
        match cmd {
            Cmd::WriteReg if tx.len() >= 3 => {
                let addr = (usize::from(tx[1]) << 8) | usize::from(tx[2]);
                for (k, b) in tx[3..].iter().enumerate() {
                    self.regs[(addr + k) & 0x3FF] = *b;
                }
            }
            Cmd::ReadReg if tx.len() >= 4 => {
                let addr = (usize::from(tx[1]) << 8) | usize::from(tx[2]);
                for i in 4..tx.len() {
                    let v = self.read_reg_value((addr + i - 4) & 0x3FF);
                    put(rx, i, v);
                }
            }
            Cmd::WriteBuf if tx.len() >= 2 => {
                let off = usize::from(tx[1]);
                for (k, b) in tx[2..].iter().enumerate() {
                    self.tx_fifo[(off + k) & 0xFF] = *b;
                }
                self.tx_len = self.tx_len.max(off + tx.len() - 2);
            }
            Cmd::ReadBuf if tx.len() >= 3 => {
                let off = usize::from(tx[1]);
                for i in 3..tx.len() {
                    let v = self.rx_fifo[(off + i - 3) & 0xFF];
                    put(rx, i, v);
                }
            }
            Cmd::GetIrq => {
                put(rx, 2, (self.irq_status >> 8) as u8);
                put(rx, 3, self.irq_status as u8);
            }
            Cmd::ClrIrq if tx.len() >= 3 => {
                self.irq_status &= !((u16::from(tx[1]) << 8) | u16::from(tx[2]));
            }
            Cmd::GetRxBufStatus => {
                put(rx, 2, self.rx_payload_len);
                put(rx, 3, self.rx_start_ptr);
            }
            Cmd::GetPktStatus => {
                for (k, &v) in self.pkt_status.iter().enumerate() {
                    put(rx, 2 + k, v);
                }
            }
            Cmd::GetRssiInst => put(rx, 2, self.rssi_inst),
            Cmd::SetTx if !self.tx_stuck => {
                self.irq_status |= 0x0001;
                self.tx_count += 1;
            }
            _ => {}
        }
    }

    fn rx_bytes_status(&self) -> u8 {
        if self.rx_overflow {
            return 0x80 | (self.rx_len.saturating_sub(self.rx_pos).min(0x7F) as u8);
        }
        self.rx_len.saturating_sub(self.rx_pos).min(0x7F) as u8
    }

    fn handle_cc1101(&mut self, tx: &[u8], rx: &mut Option<&mut [u8]>) {
        let hdr = tx[0];
        let read = hdr & 0x80 != 0;
        let burst = hdr & 0x40 != 0;
        let addr = usize::from(hdr & 0x3F);
        put(rx, 0, 0x0F);
        // Strobes: single-access command at 0x30..=0x3D.
        if (0x30..=0x3D).contains(&addr) && !burst && !read {
            self.cc_strobe(addr as u8);
            return;
        }
        if (0x30..=0x3D).contains(&addr) && burst && read {
            for i in 1..tx.len() {
                let a = addr + i - 1;
                let v = match a {
                    0x3B => self.rx_bytes_status(),
                    0x3A => self.tx_len.min(0x7F) as u8,
                    0x35 => {
                        if self.rx_overflow {
                            0x11
                        } else {
                            self.regs[0x35]
                        }
                    }
                    _ => self.read_reg_value(a),
                };
                put(rx, i, v);
            }
            return;
        }
        let mut a = addr;
        for (i, &b) in tx.iter().enumerate().skip(1) {
            if a == 0x3F {
                if read {
                    let v = self.rx_fifo[self.rx_pos & 0xFF];
                    if self.rx_pos < self.rx_len {
                        self.rx_pos += 1;
                    }
                    put(rx, i, v);
                } else {
                    self.tx_fifo[self.tx_len & 0xFF] = b;
                    self.tx_len += 1;
                }
            } else if read {
                let v = self.read_reg_value(a);
                put(rx, i, v);
            } else if a < 0x30 {
                self.regs[a] = b;
            }
            if burst && a != 0x3F {
                a += 1;
            }
        }
    }

    fn cc_strobe(&mut self, s: u8) {
        match s {
            0x30 => {
                // SRES: configuration back to reset values.
                for slot in self.regs.iter_mut().take(0x30) {
                    *slot = 0;
                }
                self.regs[0x35] = 0x01;
            }
            0x34 => self.regs[0x35] = 0x0D, // SRX
            0x35 => {
                // STX: completes immediately, back to idle.
                if !self.tx_stuck {
                    self.tx_count += 1;
                }
                self.regs[0x35] = 0x01;
            }
            0x36 => self.regs[0x35] = 0x01, // SIDLE
            0x3A => {
                // SFRX
                self.rx_len = 0;
                self.rx_pos = 0;
                self.rx_overflow = false;
                if self.regs[0x35] == 0x11 {
                    self.regs[0x35] = 0x01;
                }
            }
            0x3B => {
                // SFTX
                self.tx_len = 0;
            }
            _ => {}
        }
    }
}

fn put(rx: &mut Option<&mut [u8]>, i: usize, v: u8) {
    if let Some(buf) = rx.as_deref_mut() {
        if let Some(slot) = buf.get_mut(i) {
            *slot = v;
        }
    }
}

impl SpiBus for MockSpiBus {
    fn transfer(&mut self, tx: &[u8], rx: &mut [u8]) -> Result<(), RadioError> {
        if tx.len() != rx.len() {
            return Err(RadioError::SpiError);
        }
        self.handle(tx, Some(rx));
        Ok(())
    }

    fn write(&mut self, tx: &[u8]) -> Result<(), RadioError> {
        self.handle(tx, None);
        Ok(())
    }

    fn set_reset(&mut self, asserted: bool) -> Result<(), RadioError> {
        if asserted && !self.reset_asserted {
            self.reset_pulses += 1;
        }
        self.reset_asserted = asserted;
        if asserted {
            self.power_on();
        }
        Ok(())
    }

    fn is_busy(&self) -> bool {
        self.busy_stuck
    }

    fn delay_us(&mut self, us: u32) {
        self.elapsed_us = self.elapsed_us.wrapping_add(us);
    }

    fn now_us(&self) -> u32 {
        self.elapsed_us
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sx127x_register_roundtrip() {
        let mut m = MockSpiBus::new(MockChipKind::Sx1276);
        m.write(&[0x80 | 0x06, 0xAA, 0xBB, 0xCC]).unwrap();
        let mut rx = [0u8; 4];
        m.transfer(&[0x06, 0, 0, 0], &mut rx).unwrap();
        assert_eq!(&rx[1..], &[0xAA, 0xBB, 0xCC]);
        let mut v = [0u8; 2];
        m.transfer(&[0x42, 0], &mut v).unwrap();
        assert_eq!(v[1], 0x12);
        assert_eq!(m.recent(0).unwrap().head[0], 0x42);
    }

    #[test]
    fn length_mismatch_is_spi_error() {
        let mut m = MockSpiBus::new(MockChipKind::Sx1276);
        let mut rx = [0u8; 1];
        assert_eq!(m.transfer(&[1, 2], &mut rx), Err(RadioError::SpiError));
    }

    #[test]
    fn bad_version_injection() {
        let mut m = MockSpiBus::new(MockChipKind::Sx1276);
        m.bad_version = Some(0x00);
        let mut v = [0u8; 2];
        m.transfer(&[0x42, 0], &mut v).unwrap();
        assert_eq!(v[1], 0x00);
    }

    #[test]
    fn wait_not_busy_times_out() {
        let mut m = MockSpiBus::new(MockChipKind::Sx1262);
        m.busy_stuck = true;
        assert_eq!(wait_not_busy(&mut m), Err(RadioError::Timeout));
        assert!(m.elapsed_us >= 99_000);
    }

    #[test]
    fn txn_log_wraps() {
        let mut m = MockSpiBus::new(MockChipKind::Sx1276);
        for i in 0..40u8 {
            m.write(&[0x80 | 0x20, i]).unwrap();
        }
        assert_eq!(m.log_len(), 32);
        assert_eq!(m.recent(0).unwrap().head[1], 39);
    }
}
