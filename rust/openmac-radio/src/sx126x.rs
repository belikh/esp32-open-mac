//! Semtech SX1262 / SX1268 driver (LoRa and GFSK).
//!
//! Command framing and register addresses follow the public SX1261/2 and SX1268
//! datasheets, including the documented errata workarounds. The packet engine has
//! no native OOK or FLRC, so those modulations return
//! [`RadioError::UnsupportedMode`]; use the SX127x, CC1101 or the raw OOK sampler.

use crate::hal::{lora_ldro, sync16, GfskShaping, ModulationConfig, RadioHal, RadioState, RxPacketMeta};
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
const OP_SET_DIO_IRQ: u8 = 0x08;
const OP_CLR_IRQ: u8 = 0x02;
const OP_GET_IRQ: u8 = 0x12;
const OP_GET_RX_BUF_STATUS: u8 = 0x13;
const OP_GET_PACKET_STATUS: u8 = 0x14;
const OP_GET_RSSI_INST: u8 = 0x15;
const OP_WRITE_REG: u8 = 0x0D;
const OP_READ_REG: u8 = 0x1D;
const OP_READ_BUFFER: u8 = 0x1E;
const OP_SET_RX: u8 = 0x82;
const OP_CALIBRATE_IMAGE: u8 = 0x98;
const OP_SET_REGULATOR: u8 = 0x96;
#[cfg(any(test, feature = "tx-lab"))]
const OP_WRITE_BUFFER: u8 = 0x0E;
#[cfg(any(test, feature = "tx-lab"))]
const OP_SET_TX: u8 = 0x83;
#[cfg(any(test, feature = "tx-lab"))]
const OP_SET_PA_CONFIG: u8 = 0x95;
#[cfg(any(test, feature = "tx-lab"))]
const OP_SET_TX_PARAMS: u8 = 0x8E;

const REG_LORA_SYNC_MSB: u16 = 0x0740;
const REG_IQ_POLARITY: u16 = 0x0736;
const REG_BW500_FIX: u16 = 0x0889;
const REG_PA_CLAMP: u16 = 0x08D8;
const REG_GFSK_SYNC: u16 = 0x06C0;

#[cfg(any(test, feature = "tx-lab"))]
const IRQ_TX_DONE: u16 = 0x0001;
const IRQ_RX_DONE: u16 = 0x0002;
const IRQ_CRC_ERR: u16 = 0x0040;
const IRQ_MASK: u16 = 0x0263;

const FXOSC: u64 = 32_000_000;

const LORA_BW: [(u32, u8); 10] = [
    (7_800, 0x00),
    (10_400, 0x08),
    (15_600, 0x01),
    (20_800, 0x09),
    (31_250, 0x02),
    (41_700, 0x0A),
    (62_500, 0x03),
    (125_000, 0x04),
    (250_000, 0x05),
    (500_000, 0x06),
];

/// GFSK receiver bandwidth codes: (bandwidth Hz, register code), ascending.
const GFSK_BW: [(u32, u8); 21] = [
    (4_800, 0x1F),
    (5_800, 0x17),
    (7_300, 0x0F),
    (9_700, 0x1E),
    (11_700, 0x16),
    (14_600, 0x0E),
    (19_500, 0x1D),
    (23_400, 0x15),
    (29_300, 0x0D),
    (39_000, 0x1C),
    (46_900, 0x14),
    (58_600, 0x0C),
    (78_200, 0x1B),
    (93_800, 0x13),
    (117_300, 0x0B),
    (156_200, 0x1A),
    (187_200, 0x12),
    (234_300, 0x0A),
    (312_000, 0x19),
    (373_600, 0x11),
    (467_000, 0x09),
];

/// SX126x family member.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sx126xVariant {
    /// SX1262: 150-960 MHz.
    Sx1262,
    /// SX1268: 410-810 MHz (China bands).
    Sx1268,
}

impl Sx126xVariant {
    fn frequency_ok(self, hz: u32) -> bool {
        match self {
            Self::Sx1262 => (150_000_000..=960_000_000).contains(&hz),
            Self::Sx1268 => (410_000_000..=810_000_000).contains(&hz),
        }
    }
}

/// SX126x driver over an [`SpiBus`] with a BUSY line.
#[derive(Debug)]
pub struct Sx126xDriver<B: SpiBus> {
    bus: B,
    variant: Sx126xVariant,
    freq_hz: u32,
    modulation: Option<ModulationConfig>,
    state: RadioState,
}

impl<B: SpiBus> Sx126xDriver<B> {
    /// Wraps a bus. Call [`RadioHal::init`] before use.
    pub fn new(bus: B, variant: Sx126xVariant) -> Self {
        Self {
            bus,
            variant,
            freq_hz: 0,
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

    /// Issues a read-type command and returns the response bytes after the two
    /// header bytes (RFU and status).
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
        let mut tx = [0u8; 16];
        if data.len() > 13 {
            return Err(RadioError::InvalidArg);
        }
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

    fn apply_pa_clamp(&mut self) -> Result<(), RadioError> {
        // Errata: clamp the PA to avoid over-voltage damage on mismatched antennas.
        let v = self.read_reg(REG_PA_CLAMP)?;
        self.write_reg(REG_PA_CLAMP, &[v | 0x1E])
    }

    fn calibrate_image(&mut self, hz: u32) -> Result<(), RadioError> {
        const MHZ: u32 = 1_000_000;
        let pair = match hz / MHZ {
            430..=440 => Some([0x6B, 0x6F]),
            470..=510 => Some([0x75, 0x81]),
            779..=787 => Some([0xC1, 0xC5]),
            863..=870 => Some([0xD7, 0xDB]),
            902..=928 => Some([0xE1, 0xE9]),
            _ => None,
        };
        match pair {
            Some(p) => self.cmd(&[OP_CALIBRATE_IMAGE, p[0], p[1]]),
            None => Ok(()),
        }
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
            } => self.cmd(&[
                OP_SET_PACKET_PARAMS,
                (preamble_syms >> 8) as u8,
                preamble_syms as u8,
                u8::from(implicit_header),
                payload_len,
                u8::from(crc_on),
                u8::from(iq_inverted),
            ]),
            ModulationConfig::Fsk {
                preamble_bytes,
                sync_len,
                crc_on,
                ..
            } => {
                let bits = preamble_bytes.saturating_mul(8);
                let detector = if preamble_bytes >= 2 { 0x05 } else { 0x04 };
                self.cmd(&[
                    OP_SET_PACKET_PARAMS,
                    (bits >> 8) as u8,
                    bits as u8,
                    detector,
                    sync_len * 8,
                    0x00,
                    0x01, // variable-length packets
                    payload_len,
                    if crc_on { 0x02 } else { 0x01 },
                    0x00,
                ])
            }
            _ => Err(RadioError::UnsupportedMode),
        }
    }

    fn apply_lora(&mut self, cfg: &ModulationConfig) -> Result<(), RadioError> {
        let ModulationConfig::Lora {
            sf,
            bw_hz,
            cr_denom,
            preamble_syms,
            sync_word,
            iq_inverted,
            ..
        } = *cfg
        else {
            return Err(RadioError::InvalidArg);
        };
        if !(5..=12).contains(&sf) || !(5..=8).contains(&cr_denom) || preamble_syms < 6 {
            return Err(RadioError::InvalidArg);
        }
        let bw_code = LORA_BW
            .iter()
            .find(|(hz, _)| *hz == bw_hz)
            .map(|(_, c)| *c)
            .ok_or(RadioError::BandwidthOutOfRange)?;
        self.modulation = Some(*cfg);
        self.cmd(&[OP_SET_PACKET_TYPE, 0x01])?;
        self.cmd(&[
            OP_SET_MOD_PARAMS,
            sf,
            bw_code,
            cr_denom - 4,
            u8::from(lora_ldro(sf, bw_hz)),
        ])?;
        self.packet_params(0xFF)?;
        let sync = sync16(sync_word);
        self.write_reg(REG_LORA_SYNC_MSB, &[(sync >> 8) as u8, sync as u8])?;
        // Errata 15.1: bit 2 of 0x0889 must be clear for 500 kHz, set otherwise.
        let r = self.read_reg(REG_BW500_FIX)?;
        let r = if bw_hz == 500_000 { r & !0x04 } else { r | 0x04 };
        self.write_reg(REG_BW500_FIX, &[r])?;
        // Errata 15.4: IQ polarity register tracks the inverted-IQ setting.
        let iq = self.read_reg(REG_IQ_POLARITY)?;
        let iq = if iq_inverted { iq & !0x04 } else { iq | 0x04 };
        self.write_reg(REG_IQ_POLARITY, &[iq])?;
        Ok(())
    }

    fn apply_fsk(&mut self, cfg: &ModulationConfig) -> Result<(), RadioError> {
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
        if !(600..=300_000).contains(&bitrate_bps) || fdev_hz == 0 || fdev_hz > 200_000 || sync_len > 8 {
            return Err(RadioError::InvalidArg);
        }
        let shape: u8 = match shaping {
            GfskShaping::None => 0x00,
            GfskShaping::Bt0p3 => 0x08,
            GfskShaping::Bt0p5 => 0x09,
            GfskShaping::Bt0p7 => 0x0A,
            GfskShaping::Bt1p0 => 0x0B,
        };
        let bw_code = GFSK_BW
            .iter()
            .find(|(hz, _)| *hz >= rx_bw_hz)
            .map(|(_, c)| *c)
            .ok_or(RadioError::BandwidthOutOfRange)?;
        let br = ((32 * FXOSC) / u64::from(bitrate_bps)) as u32;
        let fdev = ((u64::from(fdev_hz) << 25) / FXOSC) as u32;
        self.modulation = Some(*cfg);
        self.cmd(&[OP_SET_PACKET_TYPE, 0x00])?;
        self.cmd(&[
            OP_SET_MOD_PARAMS,
            (br >> 16) as u8,
            (br >> 8) as u8,
            br as u8,
            shape,
            bw_code,
            (fdev >> 16) as u8,
            (fdev >> 8) as u8,
            fdev as u8,
        ])?;
        self.packet_params(0xFF)?;
        if sync_len > 0 {
            self.write_reg(REG_GFSK_SYNC, &sync_word[..usize::from(sync_len)])?;
        }
        Ok(())
    }
}

impl<B: SpiBus> RadioHal for Sx126xDriver<B> {
    fn init(&mut self) -> Result<(), RadioError> {
        self.bus.set_reset(true)?;
        self.bus.delay_us(100);
        self.bus.set_reset(false)?;
        self.bus.delay_us(5_000);
        wait_not_busy(&mut self.bus)?;
        self.set_standby()?;
        let id = self.read_reg(REG_LORA_SYNC_MSB)?;
        if id != 0x14 && id != 0x34 {
            return Err(RadioError::ChipNotFound(id));
        }
        self.modulation = None;
        self.freq_hz = 0;
        self.cmd(&[OP_SET_REGULATOR, 0x01])?; // DC-DC
        self.cmd(&[OP_SET_BUFFER_BASE, 0x00, 0x00])?;
        let m = IRQ_MASK.to_be_bytes();
        self.cmd(&[OP_SET_DIO_IRQ, m[0], m[1], m[0], m[1], 0, 0, 0, 0])?;
        self.apply_pa_clamp()?;
        Ok(())
    }

    fn set_state(&mut self, state: RadioState) -> Result<(), RadioError> {
        match state {
            RadioState::Tx => Err(RadioError::TxForbidden),
            RadioState::Sleep => {
                self.cmd(&[OP_SET_SLEEP, 0x04])?; // warm start keeps configuration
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
        if !self.variant.frequency_ok(hz) {
            return Err(RadioError::FrequencyOutOfRange);
        }
        self.freq_hz = hz;
        self.calibrate_image(hz)?;
        let f = ((u64::from(hz) << 25) / FXOSC) as u32;
        self.cmd(&[
            OP_SET_RF_FREQUENCY,
            (f >> 24) as u8,
            (f >> 16) as u8,
            (f >> 8) as u8,
            f as u8,
        ])
    }

    fn set_modulation(&mut self, cfg: &ModulationConfig) -> Result<(), RadioError> {
        match cfg {
            ModulationConfig::Lora { .. } => self.apply_lora(cfg),
            ModulationConfig::Fsk { .. } => self.apply_fsk(cfg),
            ModulationConfig::Ook { .. } | ModulationConfig::Flrc { .. } => {
                Err(RadioError::UnsupportedMode)
            }
        }
    }

    fn start_rx(&mut self) -> Result<(), RadioError> {
        if self.modulation.is_none() {
            return Err(RadioError::InvalidArg);
        }
        self.cmd(&[OP_CLR_IRQ, 0xFF, 0xFF])?;
        self.cmd(&[OP_SET_BUFFER_BASE, 0x00, 0x00])?;
        self.packet_params(0xFF)?;
        self.cmd(&[OP_SET_RX, 0xFF, 0xFF, 0xFF])?; // continuous
        self.state = RadioState::Rx;
        Ok(())
    }

    fn poll_rx(&mut self, out: &mut [u8]) -> Result<Option<(usize, RxPacketMeta)>, RadioError> {
        let cfg = self.modulation.ok_or(RadioError::InvalidArg)?;
        let irq = self.cmd_read::<2>(OP_GET_IRQ)?;
        let irq = u16::from_be_bytes(irq);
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
        let status = self.cmd_read::<3>(OP_GET_PACKET_STATUS)?;
        let (rssi, snr, crc_on) = match cfg {
            ModulationConfig::Lora { crc_on, .. } => {
                (-(i16::from(status[0]) / 2), status[1] as i8, crc_on)
            }
            ModulationConfig::Fsk { crc_on, .. } => (-(i16::from(status[2]) / 2), 0, crc_on),
            _ => return Err(RadioError::UnsupportedMode),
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
        if self.modulation.is_none() || payload.is_empty() || !(-9..=22).contains(&power_dbm) {
            return Err(RadioError::InvalidArg);
        }
        if payload.len() > 255 {
            return Err(RadioError::PayloadTooLarge);
        }
        duty.check_and_record(now_ms, airtime_ms)?;

        self.set_standby()?;
        self.apply_pa_clamp()?;
        // 22 dBm capable PA configuration for SX1262/SX1268.
        self.cmd(&[OP_SET_PA_CONFIG, 0x04, 0x07, 0x00, 0x01])?;
        self.cmd(&[OP_SET_TX_PARAMS, power_dbm as u8, 0x04])?;
        self.cmd(&[OP_SET_BUFFER_BASE, 0x00, 0x00])?;
        self.packet_params(payload.len() as u8)?;
        let mut tx = [0u8; 258];
        tx[0] = OP_WRITE_BUFFER;
        tx[1] = 0x00;
        tx[2..2 + payload.len()].copy_from_slice(payload);
        self.cmd(&tx[..2 + payload.len()])?;
        self.cmd(&[OP_CLR_IRQ, 0xFF, 0xFF])?;
        let timeout_ms = airtime_ms.saturating_mul(2).saturating_add(100);
        let ticks = timeout_ms.saturating_mul(64).min(0x00FF_FFFF);
        self.cmd(&[OP_SET_TX, (ticks >> 16) as u8, (ticks >> 8) as u8, ticks as u8])?;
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

    fn driver(v: Sx126xVariant) -> Sx126xDriver<MockSpiBus> {
        let mut d = Sx126xDriver::new(MockSpiBus::new(MockChipKind::Sx1262), v);
        d.init().unwrap();
        d
    }

    fn lora(sf: u8, bw_hz: u32) -> ModulationConfig {
        ModulationConfig::Lora {
            sf,
            bw_hz,
            cr_denom: 5,
            preamble_syms: 8,
            sync_word: 0x12,
            implicit_header: false,
            crc_on: true,
            iq_inverted: false,
        }
    }

    fn gfsk() -> ModulationConfig {
        ModulationConfig::Fsk {
            bitrate_bps: 50_000,
            fdev_hz: 25_000,
            rx_bw_hz: 100_000,
            shaping: GfskShaping::Bt0p5,
            preamble_bytes: 5,
            sync_word: [0x55, 0x66, 0x77, 0x88, 0, 0, 0, 0],
            sync_len: 4,
            crc_on: true,
            direct_mode: false,
        }
    }

    #[test]
    fn init_applies_errata_and_resets() {
        let d = driver(Sx126xVariant::Sx1262);
        assert_eq!(d.bus().reset_pulses, 1);
        assert_eq!(d.bus().regs[0x0D8] & 0x1E, 0x1E, "PA clamp");
        assert!(d.bus().saw_opcode(0x80));
        assert!(d.bus().saw_opcode(0x96));
    }

    #[test]
    fn stuck_busy_times_out_cleanly() {
        let mut m = MockSpiBus::new(MockChipKind::Sx1262);
        m.busy_stuck = true;
        let mut d = Sx126xDriver::new(m, Sx126xVariant::Sx1262);
        assert_eq!(d.init(), Err(RadioError::Timeout));
        assert_eq!(d.state(), RadioState::Sleep);
    }

    #[test]
    fn wrong_chip_id() {
        let mut m = MockSpiBus::new(MockChipKind::Sx1262);
        m.bad_version = Some(0x00);
        let mut d = Sx126xDriver::new(m, Sx126xVariant::Sx1262);
        assert_eq!(d.init(), Err(RadioError::ChipNotFound(0)));
    }

    #[test]
    fn bands() {
        let mut d = driver(Sx126xVariant::Sx1262);
        d.set_frequency_hz(150_000_000).unwrap();
        d.set_frequency_hz(960_000_000).unwrap();
        assert_eq!(d.set_frequency_hz(149_999_999), Err(RadioError::FrequencyOutOfRange));
        assert_eq!(d.set_frequency_hz(960_000_001), Err(RadioError::FrequencyOutOfRange));
        let mut d = driver(Sx126xVariant::Sx1268);
        d.set_frequency_hz(470_000_000).unwrap();
        assert_eq!(d.set_frequency_hz(868_000_000), Err(RadioError::FrequencyOutOfRange));
    }

    #[test]
    fn rf_frequency_word_and_image_calibration() {
        let mut d = driver(Sx126xVariant::Sx1262);
        d.set_frequency_hz(868_000_000).unwrap();
        // 868 MHz * 2^25 / 32 MHz = 0x36400000.
        let t = d.bus().recent(0).unwrap();
        assert_eq!(&t.head[..5], &[0x86, 0x36, 0x40, 0x00, 0x00]);
        let cal = d.bus().recent(1).unwrap();
        assert_eq!(&cal.head[..3], &[0x98, 0xD7, 0xDB]);
    }

    #[test]
    fn lora_params_and_errata() {
        let mut d = driver(Sx126xVariant::Sx1262);
        d.set_modulation(&lora(12, 125_000)).unwrap();
        let r = &d.bus().regs;
        assert_eq!(r[0x340], 0x14);
        assert_eq!(r[0x341], 0x24);
        assert_eq!(r[0x089] & 0x04, 0x04);
        assert_eq!(r[0x336] & 0x04, 0x04);
        d.set_modulation(&lora(7, 500_000)).unwrap();
        assert_eq!(d.bus().regs[0x089] & 0x04, 0, "500 kHz errata 15.1");
        // Last SetPacketParams precedes the register writes; find modulation params.
        assert!(d.bus().saw_opcode(0x8B));
        assert_eq!(d.set_modulation(&lora(13, 125_000)), Err(RadioError::InvalidArg));
        assert_eq!(d.set_modulation(&lora(7, 100_000)), Err(RadioError::BandwidthOutOfRange));
    }

    #[test]
    fn modulation_params_bytes() {
        let mut d = driver(Sx126xVariant::Sx1262);
        d.set_modulation(&lora(12, 125_000)).unwrap();
        // The bus log order: packet type, mod params, packet params, then register traffic.
        let mut found = false;
        for i in 0..d.bus().log_len() {
            let t = d.bus().recent(i).unwrap();
            if t.head[0] == 0x8B {
                assert_eq!(&t.head[1..5], &[12, 0x04, 1, 1]);
                found = true;
            }
        }
        assert!(found);
    }

    #[test]
    fn ook_and_flrc_unsupported() {
        let mut d = driver(Sx126xVariant::Sx1262);
        let ook = ModulationConfig::Ook {
            bitrate_bps: 4_000,
            rx_bw_hz: 50_000,
            threshold_db: 0,
            direct_mode: false,
        };
        assert_eq!(d.set_modulation(&ook), Err(RadioError::UnsupportedMode));
        let flrc = ModulationConfig::Flrc {
            bitrate_bps: 1_000_000,
            cr: 0,
            shaping: GfskShaping::None,
            sync_word: [0; 4],
        };
        assert_eq!(d.set_modulation(&flrc), Err(RadioError::UnsupportedMode));
    }

    #[test]
    fn gfsk_params() {
        let mut d = driver(Sx126xVariant::Sx1262);
        d.set_modulation(&gfsk()).unwrap();
        // 50 kbit/s: 32*32e6/50e3 = 20480 = 0x005000; fdev 25 kHz = 0x01A3D7 -> 26843.
        let mut seen = false;
        for i in 0..d.bus().log_len() {
            let t = d.bus().recent(i).unwrap();
            if t.head[0] == 0x8B {
                assert_eq!(&t.head[1..4], &[0x00, 0x50, 0x00]);
                assert_eq!(t.head[4], 0x09);
                assert_eq!(t.head[5], 0x0B); // 117.3 kHz >= 100 kHz
                seen = true;
            }
        }
        assert!(seen);
        assert_eq!(&d.bus().regs[0x2C0..0x2C4], &[0x55, 0x66, 0x77, 0x88]);
        let mut direct = gfsk();
        if let ModulationConfig::Fsk { direct_mode, .. } = &mut direct {
            *direct_mode = true;
        }
        assert_eq!(d.set_modulation(&direct), Err(RadioError::UnsupportedMode));
    }

    #[test]
    fn state_transitions() {
        let mut d = driver(Sx126xVariant::Sx1262);
        assert_eq!(d.set_state(RadioState::Tx), Err(RadioError::TxForbidden));
        d.set_state(RadioState::Sleep).unwrap();
        assert_eq!(d.state(), RadioState::Sleep);
        d.set_state(RadioState::Standby).unwrap();
        d.set_state(RadioState::Fs).unwrap();
        assert_eq!(d.set_state(RadioState::Rx), Err(RadioError::InvalidArg), "no modulation yet");
    }

    #[test]
    fn rx_lora_packet() {
        let mut d = driver(Sx126xVariant::Sx1262);
        d.set_frequency_hz(868_100_000).unwrap();
        d.set_modulation(&lora(7, 125_000)).unwrap();
        d.start_rx().unwrap();
        assert_eq!(d.state(), RadioState::Rx);
        let mut out = [0u8; 16];
        assert_eq!(d.poll_rx(&mut out), Ok(None));
        {
            let b = d.bus_mut();
            b.rx_fifo[5..8].copy_from_slice(&[7, 8, 9]);
            b.rx_payload_len = 3;
            b.rx_start_ptr = 5;
            b.pkt_status = [80, (-12i8) as u8, 90];
            b.irq_status = IRQ_RX_DONE;
        }
        let (n, meta) = d.poll_rx(&mut out).unwrap().unwrap();
        assert_eq!(&out[..n], &[7, 8, 9]);
        assert_eq!(meta.rssi_dbm, -40);
        assert_eq!(meta.snr_db_q2, -12);
        assert_eq!(d.poll_rx(&mut out), Ok(None), "IRQ cleared");
        d.bus_mut().irq_status = IRQ_RX_DONE | IRQ_CRC_ERR;
        assert_eq!(d.poll_rx(&mut out), Err(RadioError::CrcMismatch));
        d.bus_mut().irq_status = IRQ_RX_DONE;
        let mut tiny = [0u8; 2];
        assert_eq!(d.poll_rx(&mut tiny), Err(RadioError::BufferTooSmall));
    }

    #[test]
    fn rssi_inst() {
        let mut d = driver(Sx126xVariant::Sx1262);
        d.bus_mut().rssi_inst = 190;
        assert_eq!(d.read_rssi_dbm(), Ok(-95));
    }

    #[test]
    fn transmit_flow() {
        let mut d = driver(Sx126xVariant::Sx1262);
        d.set_frequency_hz(868_100_000).unwrap();
        d.set_modulation(&lora(7, 125_000)).unwrap();
        let mut duty = DutyCycleLimiter::with_duty_bp(100).unwrap();
        let permit = TxPermitToken::acquire_lab_only();
        d.transmit(&permit, &mut duty, 0, 50, 14, b"ping").unwrap();
        assert_eq!(&d.bus().tx_fifo[..4], b"ping");
        assert_eq!(d.bus().tx_count, 1);
        assert_eq!(d.state(), RadioState::Standby);
        assert_eq!(d.transmit(&permit, &mut duty, 1, 50, 23, b"x"), Err(RadioError::InvalidArg));
        let big = [0u8; 255];
        d.transmit(&permit, &mut duty, 100, 50, -9, &big).unwrap();
        d.bus_mut().tx_stuck = true;
        assert_eq!(d.transmit(&permit, &mut duty, 200, 50, 0, b"x"), Err(RadioError::Timeout));
        assert_eq!(d.state(), RadioState::Standby);
    }

    #[test]
    fn transmit_blocked_by_duty() {
        let mut d = driver(Sx126xVariant::Sx1262);
        d.set_modulation(&lora(7, 125_000)).unwrap();
        let mut duty = DutyCycleLimiter::with_duty_bp(10).unwrap();
        let permit = TxPermitToken::acquire_lab_only();
        let before = d.bus().txn_count;
        assert!(matches!(
            d.transmit(&permit, &mut duty, 0, 5_000, 14, b"x"),
            Err(RadioError::DutyCycleExceeded { .. })
        ));
        assert_eq!(d.bus().txn_count, before);
    }
}
