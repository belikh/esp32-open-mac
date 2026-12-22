//! Semtech SX1280 driver: 2.4 GHz LoRa, FLRC and GFSK.
//!
//! Command framing and register addresses follow the public SX1280/SX1281
//! datasheet. There is no OOK in the 2.4 GHz packet engine and no sub-GHz
//! tuning; those requests are rejected.

use crate::hal::{
    GfskShaping, ModulationConfig, RadioHal, RadioState, RxPacketMeta, FLRC_CR_1_1, FLRC_CR_1_2,
    FLRC_CR_3_4,
};
use crate::spi::{wait_not_busy, SpiBus};
use crate::RadioError;

const OP_SET_STANDBY: u8 = 0x80;
const OP_SET_SLEEP: u8 = 0x84;
const OP_SET_FS: u8 = 0xC1;
const OP_SET_PACKET_TYPE: u8 = 0x8A;
const OP_SET_RF_FREQUENCY: u8 = 0x86;
const OP_SET_BUFFER_BASE: u8 = 0x8F;
const OP_SET_MOD_PARAMS: u8 = 0x8B;
const OP_SET_PACKET_PARAMS: u8 = 0x8C;
const OP_SET_DIO_IRQ: u8 = 0x8D;
const OP_CLR_IRQ: u8 = 0x97;
const OP_GET_IRQ: u8 = 0x15;
const OP_GET_RX_BUF_STATUS: u8 = 0x17;
const OP_GET_PACKET_STATUS: u8 = 0x1D;
const OP_GET_RSSI_INST: u8 = 0x1F;
const OP_WRITE_REG: u8 = 0x18;
const OP_READ_REG: u8 = 0x19;
const OP_READ_BUFFER: u8 = 0x1B;
const OP_SET_RX: u8 = 0x82;
const OP_SET_REGULATOR: u8 = 0x96;
#[cfg(any(test, feature = "tx-lab"))]
const OP_WRITE_BUFFER: u8 = 0x1A;
#[cfg(any(test, feature = "tx-lab"))]
const OP_SET_TX: u8 = 0x83;
#[cfg(any(test, feature = "tx-lab"))]
const OP_SET_TX_PARAMS: u8 = 0x8E;

const REG_FIRMWARE: u16 = 0x0153;
const REG_LORA_SF_FIX: u16 = 0x0925;
const REG_LORA_FIX2: u16 = 0x093C;
const REG_LORA_SYNC_MSB: u16 = 0x0944;
const REG_GFSK_SYNC: u16 = 0x09CE;
const REG_FLRC_SYNC: u16 = 0x09CF;

#[cfg(any(test, feature = "tx-lab"))]
const IRQ_TX_DONE: u16 = 0x0001;
const IRQ_RX_DONE: u16 = 0x0002;
const IRQ_CRC_ERR: u16 = 0x0040;
const IRQ_MASK: u16 = 0x4063;

const FXOSC: u64 = 52_000_000;

const LORA_BW: [(u32, u8); 4] = [
    (203_125, 0x34),
    (406_250, 0x26),
    (812_500, 0x18),
    (1_625_000, 0x0A),
];

/// GFSK bit rate / bandwidth codes: (bit rate bps, bandwidth Hz, code).
const GFSK_BR_BW: [(u32, u32, u8); 13] = [
    (125_000, 300_000, 0xEF),
    (250_000, 300_000, 0xC7),
    (250_000, 600_000, 0xCE),
    (400_000, 600_000, 0xAA),
    (400_000, 1_200_000, 0xB1),
    (500_000, 600_000, 0x86),
    (500_000, 1_200_000, 0x8D),
    (800_000, 1_200_000, 0x69),
    (800_000, 2_400_000, 0x70),
    (1_000_000, 1_200_000, 0x45),
    (1_000_000, 2_400_000, 0x4C),
    (1_600_000, 2_400_000, 0x28),
    (2_000_000, 2_400_000, 0x04),
];

/// FLRC bit rate / bandwidth codes: (bit rate bps, code).
const FLRC_BR_BW: [(u32, u8); 6] = [
    (260_000, 0xEB),
    (325_000, 0xC7),
    (520_000, 0xAA),
    (650_000, 0x86),
    (1_040_000, 0x69),
    (1_300_000, 0x45),
];

/// SX1280 driver over an [`SpiBus`] with a BUSY line.
#[derive(Debug)]
pub struct Sx1280Driver<B: SpiBus> {
    bus: B,
    modulation: Option<ModulationConfig>,
    state: RadioState,
}

fn shaping_code(s: GfskShaping) -> Result<u8, RadioError> {
    match s {
        GfskShaping::None => Ok(0x00),
        GfskShaping::Bt1p0 => Ok(0x10),
        GfskShaping::Bt0p5 => Ok(0x20),
        GfskShaping::Bt0p3 | GfskShaping::Bt0p7 => Err(RadioError::UnsupportedMode),
    }
}

/// Encodes a LoRa preamble length as mantissa x 2^exponent (smallest value >= `syms`).
fn preamble_code(syms: u16) -> Option<u8> {
    let mut best: Option<(u32, u8)> = None;
    for exp in 1..=15u8 {
        for mant in 1..=15u8 {
            let v = u32::from(mant) << exp;
            if v >= u32::from(syms) && best.is_none_or(|(b, _)| v < b) {
                best = Some((v, (exp << 4) | mant));
            }
        }
    }
    best.map(|(_, c)| c)
}

impl<B: SpiBus> Sx1280Driver<B> {
    /// Wraps a bus. Call [`RadioHal::init`] before use.
    pub fn new(bus: B) -> Self {
        Self {
            bus,
            modulation: None,
            state: RadioState::Sleep,
        }
    }

    /// Releases the bus.
    pub fn into_bus(self) -> B {
        self.bus
    }

    /// Borrows the bus.
    pub fn bus(&self) -> &B {
        &self.bus
    }

    /// Mutably borrows the bus.
    pub fn bus_mut(&mut self) -> &mut B {
        &mut self.bus
    }

    /// Current state as last commanded.
    pub fn state(&self) -> RadioState {
        self.state
    }

    fn cmd(&mut self, tx: &[u8]) -> Result<(), RadioError> {
        wait_not_busy(&mut self.bus)?;
        self.bus.write(tx)
    }

    fn cmd_read<const N: usize>(&mut self, op: u8) -> Result<[u8; N], RadioError> {
        wait_not_busy(&mut self.bus)?;
        let mut tx = [0u8; 16];
        let mut rx = [0u8; 16];
        tx[0] = op;
        self.bus.transfer(&tx[..2 + N], &mut rx[..2 + N])?;
        let mut out = [0u8; N];
        out.copy_from_slice(&rx[2..2 + N]);
        Ok(out)
    }

    fn write_reg(&mut self, addr: u16, data: &[u8]) -> Result<(), RadioError> {
        if data.len() > 13 {
            return Err(RadioError::InvalidArg);
        }
        let mut tx = [0u8; 16];
        tx[0] = OP_WRITE_REG;
        tx[1] = (addr >> 8) as u8;
        tx[2] = addr as u8;
        tx[3..3 + data.len()].copy_from_slice(data);
        self.cmd(&tx[..3 + data.len()])
    }

    fn read_reg(&mut self, addr: u16) -> Result<u8, RadioError> {
        wait_not_busy(&mut self.bus)?;
        let tx = [OP_READ_REG, (addr >> 8) as u8, addr as u8, 0, 0];
        let mut rx = [0u8; 5];
        self.bus.transfer(&tx, &mut rx)?;
        Ok(rx[4])
    }

    fn set_standby(&mut self) -> Result<(), RadioError> {
        self.cmd(&[OP_SET_STANDBY, 0x00])?;
        self.state = RadioState::Standby;
        Ok(())
    }

    /// Sends `SetPacketParams` for the stored modulation with `payload_len`.
    fn packet_params(&mut self, payload_len: u8) -> Result<(), RadioError> {
        match self.modulation.ok_or(RadioError::InvalidArg)? {
            ModulationConfig::Lora {
                preamble_syms,
                implicit_header,
                crc_on,
                iq_inverted,
                ..
            } => {
                let pre = preamble_code(preamble_syms).ok_or(RadioError::InvalidArg)?;
                self.cmd(&[
                    OP_SET_PACKET_PARAMS,
                    pre,
                    if implicit_header { 0x80 } else { 0x00 },
                    payload_len,
                    if crc_on { 0x20 } else { 0x00 },
                    if iq_inverted { 0x00 } else { 0x40 },
                    0,
                    0,
                ])
            }
            ModulationConfig::Fsk {
                preamble_bytes,
                sync_len,
                crc_on,
                ..
            } => {
                // GFSK preamble length codes step in 4-bit units up to 32 bits.
                let pre = match preamble_bytes {
                    0 => 0x00,
                    1 => 0x30,
                    2 => 0x50,
                    3 => 0x60,
                    _ => 0x70,
                };
                let sync = if sync_len == 0 {
                    (0x00, 0x00)
                } else {
                    ((sync_len - 1) * 2, 0x10)
                };
                self.cmd(&[
                    OP_SET_PACKET_PARAMS,
                    pre,
                    sync.0,
                    sync.1,
                    0x20, // variable length
                    payload_len,
                    if crc_on { 0x20 } else { 0x00 },
                    0x08, // whitening off
                ])
            }
            ModulationConfig::Flrc { .. } => self.cmd(&[
                OP_SET_PACKET_PARAMS,
                0x70,
                0x04,
                0x10,
                0x20, // variable length
                payload_len,
                0x20, // 2-byte CRC
                0x08,
            ]),
            ModulationConfig::Ook { .. } => Err(RadioError::UnsupportedMode),
        }
    }

    fn apply_lora(&mut self, cfg: &ModulationConfig) -> Result<(), RadioError> {
        let ModulationConfig::Lora {
            sf,
            bw_hz,
            cr_denom,
            preamble_syms,
            sync_word,
            ..
        } = *cfg
        else {
            return Err(RadioError::InvalidArg);
        };
        if !(5..=12).contains(&sf) || !(5..=8).contains(&cr_denom) || preamble_code(preamble_syms).is_none() {
            return Err(RadioError::InvalidArg);
        }
        let bw_code = LORA_BW
            .iter()
            .find(|(hz, _)| *hz == bw_hz)
            .map(|(_, c)| *c)
            .ok_or(RadioError::BandwidthOutOfRange)?;
        self.modulation = Some(*cfg);
        self.cmd(&[OP_SET_PACKET_TYPE, 0x01])?;
        self.cmd(&[OP_SET_MOD_PARAMS, sf << 4, bw_code, cr_denom - 4])?;
        // Datasheet-required SF specific tuning after SetModulationParams.
        let fix = match sf {
            5 | 6 => 0x1E,
            7 | 8 => 0x37,
            _ => 0x32,
        };
        self.write_reg(REG_LORA_SF_FIX, &[fix])?;
        self.write_reg(REG_LORA_FIX2, &[0x01])?;
        self.packet_params(0xFF)?;
        let s = crate::hal::sync16(sync_word);
        self.write_reg(REG_LORA_SYNC_MSB, &[(s >> 8) as u8, s as u8])
    }

    fn apply_gfsk(&mut self, cfg: &ModulationConfig) -> Result<(), RadioError> {
        let ModulationConfig::Fsk {
            bitrate_bps,
            fdev_hz,
            rx_bw_hz,
            shaping,
            sync_word,
            sync_len,
            direct_mode,
            ..
        } = *cfg
        else {
            return Err(RadioError::InvalidArg);
        };
        if direct_mode {
            return Err(RadioError::UnsupportedMode);
        }
        if !(125_000..=2_000_000).contains(&bitrate_bps) || fdev_hz == 0 || !(1..=5).contains(&sync_len.max(1)) || sync_len > 5 {
            return Err(RadioError::InvalidArg);
        }
        if !(300_000..=2_400_000).contains(&rx_bw_hz) {
            return Err(RadioError::BandwidthOutOfRange);
        }
        let shape = shaping_code(shaping)?;
        // Pick the entry with the right bit rate and the narrowest bandwidth >= requested.
        let code = GFSK_BR_BW
            .iter()
            .filter(|(br, bw, _)| *br == nearest_rate(bitrate_bps) && *bw >= rx_bw_hz)
            .min_by_key(|(_, bw, _)| *bw)
            .map(|(_, _, c)| *c)
            .ok_or(RadioError::BandwidthOutOfRange)?;
        // Modulation index h = 2 * fdev / bitrate, in hundredths.
        let h100 = (200 * u64::from(fdev_hz) / u64::from(bitrate_bps)) as u32;
        let index: u8 = if h100 <= 42 {
            0
        } else if h100 <= 62 {
            1
        } else {
            (1 + (h100.saturating_sub(50) + 12) / 25).min(15) as u8
        };
        self.modulation = Some(*cfg);
        self.cmd(&[OP_SET_PACKET_TYPE, 0x00])?;
        self.cmd(&[OP_SET_MOD_PARAMS, code, index, shape])?;
        self.packet_params(0xFF)?;
        if sync_len > 0 {
            self.write_reg(REG_GFSK_SYNC, &sync_word[..usize::from(sync_len)])?;
        }
        Ok(())
    }

    fn apply_flrc(&mut self, cfg: &ModulationConfig) -> Result<(), RadioError> {
        let ModulationConfig::Flrc {
            bitrate_bps,
            cr,
            shaping,
            sync_word,
        } = *cfg
        else {
            return Err(RadioError::InvalidArg);
        };
        if !(260_000..=1_300_000).contains(&bitrate_bps) {
            return Err(RadioError::InvalidArg);
        }
        let cr_code = match cr {
            FLRC_CR_1_2 => 0x00,
            FLRC_CR_3_4 => 0x02,
            FLRC_CR_1_1 => 0x04,
            _ => return Err(RadioError::InvalidArg),
        };
        let shape = shaping_code(shaping)?;
        // Nearest supported bit rate.
        let code = FLRC_BR_BW
            .iter()
            .min_by_key(|(br, _)| br.abs_diff(bitrate_bps))
            .map(|(_, c)| *c)
            .ok_or(RadioError::InvalidArg)?;
        self.modulation = Some(*cfg);
        self.cmd(&[OP_SET_PACKET_TYPE, 0x03])?;
        self.cmd(&[OP_SET_MOD_PARAMS, code, cr_code, shape])?;
        self.packet_params(0xFF)?;
        self.write_reg(REG_FLRC_SYNC, &sync_word)
    }
}

/// Snaps a requested GFSK bit rate to the nearest supported rate.
fn nearest_rate(bps: u32) -> u32 {
    let mut best = GFSK_BR_BW[0].0;
    for (br, _, _) in GFSK_BR_BW {
        if br.abs_diff(bps) < best.abs_diff(bps) {
            best = br;
        }
    }
    best
}

impl<B: SpiBus> RadioHal for Sx1280Driver<B> {
    fn init(&mut self) -> Result<(), RadioError> {
        self.bus.set_reset(true)?;
        self.bus.delay_us(100);
        self.bus.set_reset(false)?;
        self.bus.delay_us(5_000);
        wait_not_busy(&mut self.bus)?;
        self.set_standby()?;
        let fw = self.read_reg(REG_FIRMWARE)?;
        if fw == 0x00 || fw == 0xFF {
            return Err(RadioError::ChipNotFound(fw));
        }
        self.modulation = None;
        self.cmd(&[OP_SET_REGULATOR, 0x01])?; // DC-DC
        self.cmd(&[OP_SET_BUFFER_BASE, 0x00, 0x00])?;
        let m = IRQ_MASK.to_be_bytes();
        self.cmd(&[OP_SET_DIO_IRQ, m[0], m[1], m[0], m[1], 0, 0, 0, 0])?;
        Ok(())
    }

    fn set_state(&mut self, state: RadioState) -> Result<(), RadioError> {
        match state {
            RadioState::Tx => Err(RadioError::TxForbidden),
            RadioState::Sleep => {
                self.cmd(&[OP_SET_SLEEP, 0x03])?; // retain buffer and RAM
                self.state = state;
                Ok(())
            }
            RadioState::Standby => self.set_standby(),
            RadioState::Fs => {
                self.cmd(&[OP_SET_FS])?;
                self.state = state;
                Ok(())
            }
            RadioState::Rx => self.start_rx(),
        }
    }

    fn set_frequency_hz(&mut self, hz: u32) -> Result<(), RadioError> {
        if !(2_400_000_000..=2_500_000_000).contains(&hz) {
            return Err(RadioError::FrequencyOutOfRange);
        }
        let f = ((u64::from(hz) << 18) / FXOSC) as u32;
        self.cmd(&[OP_SET_RF_FREQUENCY, (f >> 16) as u8, (f >> 8) as u8, f as u8])
    }

    fn set_modulation(&mut self, cfg: &ModulationConfig) -> Result<(), RadioError> {
        match cfg {
            ModulationConfig::Lora { .. } => self.apply_lora(cfg),
            ModulationConfig::Fsk { .. } => self.apply_gfsk(cfg),
            ModulationConfig::Flrc { .. } => self.apply_flrc(cfg),
            ModulationConfig::Ook { .. } => Err(RadioError::UnsupportedMode),
        }
    }

    fn start_rx(&mut self) -> Result<(), RadioError> {
        if self.modulation.is_none() {
            return Err(RadioError::InvalidArg);
        }
        self.cmd(&[OP_CLR_IRQ, 0xFF, 0xFF])?;
        self.cmd(&[OP_SET_BUFFER_BASE, 0x00, 0x00])?;
        self.packet_params(0xFF)?;
        self.cmd(&[OP_SET_RX, 0x02, 0xFF, 0xFF])?; // 1 ms base, 0xFFFF = continuous
        self.state = RadioState::Rx;
        Ok(())
    }

    fn poll_rx(&mut self, out: &mut [u8]) -> Result<Option<(usize, RxPacketMeta)>, RadioError> {
        let cfg = self.modulation.ok_or(RadioError::InvalidArg)?;
        let irq = u16::from_be_bytes(self.cmd_read::<2>(OP_GET_IRQ)?);
        if irq & IRQ_RX_DONE == 0 {
            return Ok(None);
        }
        self.cmd(&[OP_CLR_IRQ, 0xFF, 0xFF])?;
        if irq & IRQ_CRC_ERR != 0 {
            return Err(RadioError::CrcMismatch);
        }
        let [len, start] = self.cmd_read::<2>(OP_GET_RX_BUF_STATUS)?;
        let n = usize::from(len);
        if n > out.len() {
            return Err(RadioError::BufferTooSmall);
        }
        wait_not_busy(&mut self.bus)?;
        let mut tx = [0u8; 259];
        let mut rx = [0u8; 259];
        tx[0] = OP_READ_BUFFER;
        tx[1] = start;
        self.bus.transfer(&tx[..3 + n], &mut rx[..3 + n])?;
        out[..n].copy_from_slice(&rx[3..3 + n]);
        let st = self.cmd_read::<5>(OP_GET_PACKET_STATUS)?;
        let (rssi, snr, crc_on) = match cfg {
            ModulationConfig::Lora { crc_on, .. } => (-(i16::from(st[0]) / 2), st[1] as i8, crc_on),
            ModulationConfig::Fsk { crc_on, .. } => (-(i16::from(st[0]) / 2), 0, crc_on),
            ModulationConfig::Flrc { .. } => (-(i16::from(st[0]) / 2), 0, true),
            ModulationConfig::Ook { .. } => return Err(RadioError::UnsupportedMode),
        };
        Ok(Some((
            n,
            RxPacketMeta {
                rssi_dbm: rssi,
                snr_db_q2: snr,
                lqi: 0,
                crc_ok: crc_on,
                timestamp_us: self.bus.now_us(),
            },
        )))
    }

    fn read_rssi_dbm(&mut self) -> Result<i16, RadioError> {
        let [v] = self.cmd_read::<1>(OP_GET_RSSI_INST)?;
        Ok(-(i16::from(v) / 2))
    }

    #[cfg(any(test, feature = "tx-lab"))]
    fn transmit(
        &mut self,
        permit: &crate::TxPermitToken,
        duty: &mut crate::duty::DutyCycleLimiter,
        now_ms: u32,
        airtime_ms: u32,
        power_dbm: i8,
        payload: &[u8],
    ) -> Result<(), RadioError> {
        let _ = permit;
        let cfg = self.modulation.ok_or(RadioError::InvalidArg)?;
        if payload.is_empty() || !(-18..=13).contains(&power_dbm) {
            return Err(RadioError::InvalidArg);
        }
        let max = if matches!(cfg, ModulationConfig::Flrc { .. }) { 127 } else { 255 };
        if payload.len() > max {
            return Err(RadioError::PayloadTooLarge);
        }
        duty.check_and_record(now_ms, airtime_ms)?;

        self.set_standby()?;
        self.cmd(&[OP_SET_TX_PARAMS, (power_dbm + 18) as u8, 0xE0])?;
        self.cmd(&[OP_SET_BUFFER_BASE, 0x00, 0x00])?;
        self.packet_params(payload.len() as u8)?;
        let mut tx = [0u8; 258];
        tx[0] = OP_WRITE_BUFFER;
        tx[1] = 0x00;
        tx[2..2 + payload.len()].copy_from_slice(payload);
        self.cmd(&tx[..2 + payload.len()])?;
        self.cmd(&[OP_CLR_IRQ, 0xFF, 0xFF])?;
        let timeout_ms = airtime_ms.saturating_mul(2).saturating_add(100);
        let count = timeout_ms.min(0xFFFF);
        self.cmd(&[OP_SET_TX, 0x02, (count >> 8) as u8, count as u8])?;
        self.state = RadioState::Tx;
        let mut result = Err(RadioError::Timeout);
        for _ in 0..=timeout_ms {
            let irq = u16::from_be_bytes(self.cmd_read::<2>(OP_GET_IRQ)?);
            if irq & IRQ_TX_DONE != 0 {
                result = Ok(());
                break;
            }
            self.bus.delay_us(1_000);
        }
        self.cmd(&[OP_CLR_IRQ, 0xFF, 0xFF])?;
        self.set_standby()?;
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::duty::DutyCycleLimiter;
    use crate::spi::{MockChipKind, MockSpiBus};
    use crate::TxPermitToken;

    fn driver() -> Sx1280Driver<MockSpiBus> {
        let mut d = Sx1280Driver::new(MockSpiBus::new(MockChipKind::Sx1280));
        d.init().unwrap();
        d
    }

    fn lora(sf: u8, bw_hz: u32) -> ModulationConfig {
        ModulationConfig::Lora {
            sf,
            bw_hz,
            cr_denom: 5,
            preamble_syms: 12,
            sync_word: 0x12,
            implicit_header: false,
            crc_on: true,
            iq_inverted: false,
        }
    }

    fn flrc(bps: u32, cr: u8) -> ModulationConfig {
        ModulationConfig::Flrc {
            bitrate_bps: bps,
            cr,
            shaping: GfskShaping::Bt0p5,
            sync_word: [0xDE, 0xAD, 0xBE, 0xEF],
        }
    }

    fn find_op(d: &Sx1280Driver<MockSpiBus>, op: u8) -> crate::spi::SpiTxn {
        for i in 0..d.bus().log_len() {
            let t = d.bus().recent(i).unwrap();
            if t.head[0] == op {
                return *t;
            }
        }
        panic!("opcode {op:#x} not seen");
    }

    #[test]
    fn init_checks_firmware_register() {
        let mut m = MockSpiBus::new(MockChipKind::Sx1280);
        m.bad_version = Some(0xFF);
        let mut d = Sx1280Driver::new(m);
        assert_eq!(d.init(), Err(RadioError::ChipNotFound(0xFF)));
        let mut m = MockSpiBus::new(MockChipKind::Sx1280);
        m.busy_stuck = true;
        assert_eq!(Sx1280Driver::new(m).init(), Err(RadioError::Timeout));
    }

    #[test]
    fn frequency_limits_and_word() {
        let mut d = driver();
        d.set_frequency_hz(2_400_000_000).unwrap();
        d.set_frequency_hz(2_500_000_000).unwrap();
        assert_eq!(d.set_frequency_hz(2_399_999_999), Err(RadioError::FrequencyOutOfRange));
        assert_eq!(d.set_frequency_hz(868_000_000), Err(RadioError::FrequencyOutOfRange));
        d.set_frequency_hz(2_402_000_000).unwrap();
        // 2.402 GHz * 2^18 / 52 MHz = 0xB8C4EC.
        let t = find_op(&d, 0x86);
        assert_eq!(&t.head[1..4], &[0xB8, 0xC4, 0xEC]);
    }

    #[test]
    fn lora_modes() {
        let mut d = driver();
        d.set_modulation(&lora(7, 812_500)).unwrap();
        let t = find_op(&d, 0x8B);
        assert_eq!(&t.head[1..4], &[0x70, 0x18, 0x01]);
        assert_eq!(d.bus().regs[0x125], 0x37);
        assert_eq!(d.bus().regs[0x13C], 0x01);
        d.set_modulation(&lora(12, 203_125)).unwrap();
        assert_eq!(d.bus().regs[0x125], 0x32);
        assert_eq!(d.set_modulation(&lora(4, 203_125)), Err(RadioError::InvalidArg));
        assert_eq!(d.set_modulation(&lora(7, 125_000)), Err(RadioError::BandwidthOutOfRange));
    }

    #[test]
    fn flrc_modes() {
        let mut d = driver();
        d.set_modulation(&flrc(1_300_000, FLRC_CR_3_4)).unwrap();
        let t = find_op(&d, 0x8B);
        assert_eq!(&t.head[1..4], &[0x45, 0x02, 0x20]);
        assert_eq!(&d.bus().regs[0x1CF..0x1D3], &[0xDE, 0xAD, 0xBE, 0xEF]);
        let t = find_op(&d, 0x8A);
        assert_eq!(t.head[1], 0x03, "FLRC packet type");
        assert_eq!(d.set_modulation(&flrc(100_000, 0)), Err(RadioError::InvalidArg));
        assert_eq!(d.set_modulation(&flrc(1_000_000, 9)), Err(RadioError::InvalidArg));
    }

    #[test]
    fn gfsk_and_ook() {
        let mut d = driver();
        let g = ModulationConfig::Fsk {
            bitrate_bps: 1_000_000,
            fdev_hz: 500_000,
            rx_bw_hz: 1_200_000,
            shaping: GfskShaping::Bt1p0,
            preamble_bytes: 4,
            sync_word: [1, 2, 3, 4, 5, 0, 0, 0],
            sync_len: 4,
            crc_on: true,
            direct_mode: false,
        };
        d.set_modulation(&g).unwrap();
        let t = find_op(&d, 0x8B);
        assert_eq!(&t.head[1..4], &[0x45, 0x03, 0x10]);
        let ook = ModulationConfig::Ook {
            bitrate_bps: 4_000,
            rx_bw_hz: 50_000,
            threshold_db: 0,
            direct_mode: false,
        };
        assert_eq!(d.set_modulation(&ook), Err(RadioError::UnsupportedMode));
    }

    #[test]
    fn preamble_encoding() {
        assert_eq!(preamble_code(12), Some(0x16)); // 6 << 1 = 12
        assert_eq!(preamble_code(8), Some(0x14)); // 4 << 1 = 8
    }

    #[test]
    fn tx_forbidden_in_set_state() {
        let mut d = driver();
        assert_eq!(d.set_state(RadioState::Tx), Err(RadioError::TxForbidden));
    }

    #[test]
    fn rx_flow() {
        let mut d = driver();
        d.set_frequency_hz(2_425_000_000).unwrap();
        d.set_modulation(&lora(8, 812_500)).unwrap();
        d.start_rx().unwrap();
        let mut out = [0u8; 8];
        assert_eq!(d.poll_rx(&mut out), Ok(None));
        {
            let b = d.bus_mut();
            b.rx_fifo[..3].copy_from_slice(&[4, 5, 6]);
            b.rx_payload_len = 3;
            b.rx_start_ptr = 0;
            b.pkt_status = [100, 24, 0];
            b.irq_status = IRQ_RX_DONE;
        }
        let (n, meta) = d.poll_rx(&mut out).unwrap().unwrap();
        assert_eq!(&out[..n], &[4, 5, 6]);
        assert_eq!(meta.rssi_dbm, -50);
        assert_eq!(meta.snr_db_q2, 24);
        d.bus_mut().irq_status = IRQ_RX_DONE | IRQ_CRC_ERR;
        assert_eq!(d.poll_rx(&mut out), Err(RadioError::CrcMismatch));
        d.bus_mut().rssi_inst = 160;
        assert_eq!(d.read_rssi_dbm(), Ok(-80));
    }

    #[test]
    fn transmit_flow() {
        let mut d = driver();
        d.set_frequency_hz(2_425_000_000).unwrap();
        d.set_modulation(&flrc(1_300_000, FLRC_CR_1_2)).unwrap();
        let mut duty = DutyCycleLimiter::with_duty_bp(1_000).unwrap();
        let permit = TxPermitToken::acquire_lab_only();
        d.transmit(&permit, &mut duty, 0, 5, 0, b"flrc").unwrap();
        assert_eq!(&d.bus().tx_fifo[..4], b"flrc");
        assert_eq!(find_op(&d, 0x8E).head[1], 18);
        assert_eq!(d.transmit(&permit, &mut duty, 10, 5, 14, b"x"), Err(RadioError::InvalidArg));
        let big = [0u8; 128];
        assert_eq!(d.transmit(&permit, &mut duty, 10, 5, 0, &big), Err(RadioError::PayloadTooLarge));
        d.bus_mut().tx_stuck = true;
        assert_eq!(d.transmit(&permit, &mut duty, 20, 5, 0, b"x"), Err(RadioError::Timeout));
        assert_eq!(d.state(), RadioState::Standby);
    }
}
