//! Semtech SX1276/77/78/79 driver (LoRa, FSK/GFSK and OOK).
//!
//! Register map from the public SX1276/77/78/79 datasheet. The driver is
//! polled: it uses no interrupt pins, only the IRQ flag registers.

use crate::hal::{lora_ldro, sync8, GfskShaping, ModulationConfig, RadioHal, RadioState, RxPacketMeta};
use crate::spi::SpiBus;
use crate::RadioError;

const FXOSC: u64 = 32_000_000;

#[cfg(any(test, feature = "tx-lab"))]
const REG_FIFO: u8 = 0x00;
const REG_OPMODE: u8 = 0x01;
const REG_BITRATE_MSB: u8 = 0x02;
const REG_FDEV_MSB: u8 = 0x04;
const REG_FRF_MSB: u8 = 0x06;
#[cfg(any(test, feature = "tx-lab"))]
const REG_PA_CONFIG: u8 = 0x09;
const REG_PA_RAMP: u8 = 0x0A;
const REG_RX_CONFIG: u8 = 0x0D;
const REG_LORA_FIFO_PTR: u8 = 0x0D;
const REG_LORA_TX_BASE: u8 = 0x0E;
const REG_LORA_RX_BASE: u8 = 0x0F;
const REG_LORA_RX_CURRENT: u8 = 0x10;
const REG_FSK_RSSI: u8 = 0x11;
const REG_LORA_IRQ: u8 = 0x12;
const REG_FSK_RXBW: u8 = 0x12;
const REG_LORA_RX_NB_BYTES: u8 = 0x13;
const REG_FSK_AFCBW: u8 = 0x13;
const REG_OOK_PEAK: u8 = 0x14;
const REG_OOK_FIX: u8 = 0x15;
const REG_LORA_PKT_SNR: u8 = 0x19;
const REG_LORA_PKT_RSSI: u8 = 0x1A;
const REG_LORA_RSSI: u8 = 0x1B;
const REG_LORA_MODEM1: u8 = 0x1D;
const REG_LORA_MODEM2: u8 = 0x1E;
const REG_FSK_PREAMBLE_DETECT: u8 = 0x1F;
const REG_LORA_PREAMBLE_MSB: u8 = 0x20;
const REG_LORA_PAYLOAD_LEN: u8 = 0x22;
const REG_LORA_MODEM3: u8 = 0x26;
const REG_FSK_PREAMBLE_MSB: u8 = 0x25;
const REG_FSK_SYNC_CONFIG: u8 = 0x27;
const REG_FSK_SYNC_VALUE1: u8 = 0x28;
const REG_FSK_PACKET1: u8 = 0x30;
const REG_FSK_PACKET2: u8 = 0x31;
const REG_LORA_DETECT_OPT: u8 = 0x31;
const REG_LORA_INVERT_IQ: u8 = 0x33;
const REG_FSK_FIFO_THRESH: u8 = 0x35;
const REG_LORA_DETECT_THRESH: u8 = 0x37;
const REG_LORA_SYNC_WORD: u8 = 0x39;
const REG_LORA_INVERT_IQ2: u8 = 0x3B;
const REG_FSK_IRQ1: u8 = 0x3E;
const REG_FSK_IRQ2: u8 = 0x3F;
const REG_DIO_MAPPING1: u8 = 0x40;
const REG_VERSION: u8 = 0x42;
#[cfg(any(test, feature = "tx-lab"))]
const REG_PA_DAC: u8 = 0x4D;

const MODE_SLEEP: u8 = 0;
const MODE_STANDBY: u8 = 1;
const MODE_FSRX: u8 = 4;
const MODE_RX: u8 = 5;
#[cfg(any(test, feature = "tx-lab"))]
const MODE_TX: u8 = 3;

const LORA_BW: [(u32, u8); 10] = [
    (7_800, 0),
    (10_400, 1),
    (15_600, 2),
    (20_800, 3),
    (31_250, 4),
    (41_700, 5),
    (62_500, 6),
    (125_000, 7),
    (250_000, 8),
    (500_000, 9),
];

/// SX127x family member.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sx127xVariant {
    /// SX1276: 137-1020 MHz, SF6-12.
    Sx1276,
    /// SX1277: as SX1276 but SF6-9 only.
    Sx1277,
    /// SX1278: 137-525 MHz only.
    Sx1278,
    /// SX1279: 137-960 MHz class part with the SX1276 band map.
    Sx1279,
}

impl Sx127xVariant {
    fn frequency_ok(self, hz: u32) -> bool {
        const MHZ: u32 = 1_000_000;
        let low = (137 * MHZ..=175 * MHZ).contains(&hz) || (410 * MHZ..=525 * MHZ).contains(&hz);
        match self {
            Self::Sx1278 => (137 * MHZ..=525 * MHZ).contains(&hz),
            _ => low || (862 * MHZ..=1_020 * MHZ).contains(&hz),
        }
    }

    fn max_sf(self) -> u8 {
        match self {
            Self::Sx1277 => 9,
            _ => 12,
        }
    }
}

/// SX127x driver over an [`SpiBus`].
#[derive(Debug)]
pub struct Sx127xDriver<B: SpiBus> {
    bus: B,
    variant: Sx127xVariant,
    freq_hz: u32,
    modulation: Option<ModulationConfig>,
    state: RadioState,
}

impl<B: SpiBus> Sx127xDriver<B> {
    /// Wraps a bus. Call [`RadioHal::init`] before use.
    pub fn new(bus: B, variant: Sx127xVariant) -> Self {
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

    /// Borrows the bus (for tests and diagnostics).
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

    fn read_reg(&mut self, addr: u8) -> Result<u8, RadioError> {
        let mut rx = [0u8; 2];
        self.bus.transfer(&[addr & 0x7F, 0], &mut rx)?;
        Ok(rx[1])
    }

    fn write_reg(&mut self, addr: u8, value: u8) -> Result<(), RadioError> {
        self.bus.write(&[addr | 0x80, value])
    }

    fn read_fifo(&mut self, out: &mut [u8]) -> Result<(), RadioError> {
        let n = out.len();
        if n > 256 {
            return Err(RadioError::PayloadTooLarge);
        }
        let tx = [0u8; 257];
        let mut rx = [0u8; 257];
        // tx[0] = REG_FIFO read header (0x00).
        self.bus.transfer(&tx[..=n], &mut rx[..=n])?;
        out.copy_from_slice(&rx[1..=n]);
        Ok(())
    }

    #[cfg(any(test, feature = "tx-lab"))]
    fn write_fifo(&mut self, data: &[u8]) -> Result<(), RadioError> {
        if data.len() > 256 {
            return Err(RadioError::PayloadTooLarge);
        }
        let mut tx = [0u8; 257];
        tx[0] = REG_FIFO | 0x80;
        tx[1..=data.len()].copy_from_slice(data);
        self.bus.write(&tx[..=data.len()])
    }

    fn is_lora(&self) -> bool {
        matches!(self.modulation, Some(ModulationConfig::Lora { .. }))
    }

    fn is_ook(&self) -> bool {
        matches!(self.modulation, Some(ModulationConfig::Ook { .. }))
    }

    fn lf(&self) -> bool {
        self.freq_hz != 0 && self.freq_hz <= 525_000_000
    }

    fn opmode(&self, mode: u8) -> u8 {
        let mut v = mode;
        if self.is_lora() {
            v |= 0x80;
        }
        if self.is_ook() {
            v |= 0x20;
        }
        if self.lf() {
            v |= 0x08;
        }
        v
    }

    fn set_mode(&mut self, mode: u8) -> Result<(), RadioError> {
        let v = self.opmode(mode);
        self.write_reg(REG_OPMODE, v)
    }

    #[cfg(any(test, feature = "tx-lab"))]
    fn wait_flag(&mut self, reg: u8, mask: u8, timeout_ms: u32) -> Result<(), RadioError> {
        for _ in 0..timeout_ms {
            if self.read_reg(reg)? & mask != 0 {
                return Ok(());
            }
            self.bus.delay_us(1_000);
        }
        if self.read_reg(reg)? & mask != 0 {
            return Ok(());
        }
        Err(RadioError::Timeout)
    }

    fn rssi_offset(&self) -> i16 {
        if self.lf() {
            164
        } else {
            157
        }
    }

    /// Receiver bandwidth register for FSK (`ook = false`) or OOK.
    fn rx_bw_code(bw_hz: u32, ook: bool) -> Result<u8, RadioError> {
        let shift = if ook { 3 } else { 2 };
        let min_exp = if ook { 0 } else { 1 };
        let mut best: Option<(u32, u8)> = None;
        for exp in min_exp..=7u8 {
            for (m_code, mant) in [(0u8, 16u64), (1, 20), (2, 24)] {
                let bw = (FXOSC / (mant << (u32::from(exp) + shift))) as u32;
                if bw >= bw_hz && best.is_none_or(|(b, _)| bw < b) {
                    best = Some((bw, (m_code << 3) | exp));
                }
            }
        }
        best.map(|(_, c)| c).ok_or(RadioError::BandwidthOutOfRange)
    }

    fn apply_lora(&mut self, cfg: &ModulationConfig) -> Result<(), RadioError> {
        let ModulationConfig::Lora {
            sf,
            bw_hz,
            cr_denom,
            preamble_syms,
            sync_word,
            implicit_header,
            crc_on,
            iq_inverted,
        } = *cfg
        else {
            return Err(RadioError::InvalidArg);
        };
        if !(6..=12).contains(&sf) || !(5..=8).contains(&cr_denom) || preamble_syms < 6 {
            return Err(RadioError::InvalidArg);
        }
        if sf > self.variant.max_sf() {
            return Err(RadioError::UnsupportedMode);
        }
        if sf == 6 && !implicit_header {
            return Err(RadioError::InvalidArg);
        }
        let bw_code = LORA_BW
            .iter()
            .find(|(hz, _)| *hz == bw_hz)
            .map(|(_, c)| *c)
            .ok_or(RadioError::BandwidthOutOfRange)?;

        // The long-range bit may only change in sleep.
        self.write_reg(REG_OPMODE, self.opmode(MODE_SLEEP) & 0x7F & !0x20)?;
        self.modulation = Some(*cfg);
        self.set_mode(MODE_SLEEP)?;
        self.write_reg(
            REG_LORA_MODEM1,
            (bw_code << 4) | ((cr_denom - 4) << 1) | u8::from(implicit_header),
        )?;
        self.write_reg(REG_LORA_MODEM2, (sf << 4) | (u8::from(crc_on) << 2))?;
        self.write_reg(
            REG_LORA_MODEM3,
            if lora_ldro(sf, bw_hz) { 0x08 } else { 0x00 } | 0x04,
        )?;
        self.write_reg(REG_LORA_PREAMBLE_MSB, (preamble_syms >> 8) as u8)?;
        self.write_reg(REG_LORA_PREAMBLE_MSB + 1, preamble_syms as u8)?;
        let det = self.read_reg(REG_LORA_DETECT_OPT)?;
        self.write_reg(
            REG_LORA_DETECT_OPT,
            (det & 0xF8) | if sf == 6 { 0x05 } else { 0x03 },
        )?;
        self.write_reg(REG_LORA_DETECT_THRESH, if sf == 6 { 0x0C } else { 0x0A })?;
        self.write_reg(REG_LORA_INVERT_IQ, if iq_inverted { 0x66 } else { 0x27 })?;
        self.write_reg(REG_LORA_INVERT_IQ2, if iq_inverted { 0x19 } else { 0x1D })?;
        self.write_reg(REG_LORA_SYNC_WORD, sync8(sync_word))?;
        self.write_reg(REG_LORA_PAYLOAD_LEN, 0xFF)?;
        self.write_reg(REG_LORA_TX_BASE, 0x00)?;
        self.write_reg(REG_LORA_RX_BASE, 0x00)?;
        self.write_reg(REG_DIO_MAPPING1, 0x00)?;
        self.set_mode(MODE_STANDBY)?;
        self.state = RadioState::Standby;
        Ok(())
    }

    fn apply_fsk_ook(&mut self, cfg: &ModulationConfig) -> Result<(), RadioError> {
        let (bitrate, fdev, rx_bw, shaping, preamble, sync, sync_len, crc_on, direct, ook, thr) =
            match *cfg {
                ModulationConfig::Fsk {
                    bitrate_bps,
                    fdev_hz,
                    rx_bw_hz,
                    shaping,
                    preamble_bytes,
                    sync_word,
                    sync_len,
                    crc_on,
                    direct_mode,
                } => (
                    bitrate_bps,
                    fdev_hz,
                    rx_bw_hz,
                    shaping,
                    preamble_bytes,
                    sync_word,
                    sync_len,
                    crc_on,
                    direct_mode,
                    false,
                    0u8,
                ),
                ModulationConfig::Ook {
                    bitrate_bps,
                    rx_bw_hz,
                    threshold_db,
                    direct_mode,
                } => (
                    bitrate_bps,
                    0,
                    rx_bw_hz,
                    GfskShaping::None,
                    3,
                    [0; 8],
                    0,
                    false,
                    direct_mode,
                    true,
                    threshold_db,
                ),
                _ => return Err(RadioError::UnsupportedMode),
            };
        let max_rate = if ook { 32_768 } else { 300_000 };
        if bitrate < 500 || bitrate > max_rate {
            return Err(RadioError::InvalidArg);
        }
        let br_reg = (FXOSC / u64::from(bitrate)) as u32;
        if br_reg > 0xFFFF {
            return Err(RadioError::InvalidArg);
        }
        let fdev_reg = ((u64::from(fdev) << 19) / FXOSC) as u32;
        if !ook && (fdev_reg == 0 || fdev_reg > 0x3FFF) {
            return Err(RadioError::InvalidArg);
        }
        if sync_len > 8 {
            return Err(RadioError::InvalidArg);
        }
        let ramp_shape: u8 = match shaping {
            GfskShaping::None => 0,
            GfskShaping::Bt1p0 => 1,
            GfskShaping::Bt0p5 => 2,
            GfskShaping::Bt0p3 => 3,
            GfskShaping::Bt0p7 => return Err(RadioError::UnsupportedMode),
        };
        let bw_code = Self::rx_bw_code(rx_bw, ook)?;

        self.write_reg(REG_OPMODE, self.opmode(MODE_SLEEP) & 0x7F & !0x20)?;
        self.modulation = Some(*cfg);
        self.set_mode(MODE_SLEEP)?;
        self.write_reg(REG_BITRATE_MSB, (br_reg >> 8) as u8)?;
        self.write_reg(REG_BITRATE_MSB + 1, br_reg as u8)?;
        if !ook {
            self.write_reg(REG_FDEV_MSB, (fdev_reg >> 8) as u8)?;
            self.write_reg(REG_FDEV_MSB + 1, fdev_reg as u8)?;
        }
        self.write_reg(REG_PA_RAMP, if ook { 0x09 } else { (ramp_shape << 5) | 0x09 })?;
        self.write_reg(REG_FSK_RXBW, bw_code)?;
        self.write_reg(REG_FSK_AFCBW, bw_code)?;
        self.write_reg(REG_RX_CONFIG, 0x0E)?;
        self.write_reg(REG_FSK_PREAMBLE_DETECT, 0xAA)?;
        self.write_reg(REG_FSK_PREAMBLE_MSB, (preamble >> 8) as u8)?;
        self.write_reg(REG_FSK_PREAMBLE_MSB + 1, preamble as u8)?;
        if sync_len == 0 {
            self.write_reg(REG_FSK_SYNC_CONFIG, 0x80)?;
        } else {
            self.write_reg(REG_FSK_SYNC_CONFIG, 0x90 | (sync_len - 1))?;
            for (i, b) in sync[..usize::from(sync_len)].iter().enumerate() {
                self.write_reg(REG_FSK_SYNC_VALUE1 + i as u8, *b)?;
            }
        }
        if ook {
            if thr == 0 {
                self.write_reg(REG_OOK_PEAK, 0x28)?; // bit sync + peak threshold
            } else {
                self.write_reg(REG_OOK_PEAK, 0x20)?; // bit sync + fixed threshold
                self.write_reg(REG_OOK_FIX, thr)?;
            }
        }
        self.write_reg(REG_FSK_PACKET1, 0x80 | (u8::from(crc_on) << 4))?;
        // DataMode bit 6: 1 packet, 0 continuous (direct).
        self.write_reg(REG_FSK_PACKET2, if direct { 0x00 } else { 0x40 })?;
        self.write_reg(REG_FSK_FIFO_THRESH, 0x8F)?;
        self.set_mode(MODE_STANDBY)?;
        self.state = RadioState::Standby;
        Ok(())
    }

    #[cfg(any(test, feature = "tx-lab"))]
    fn pa_settings(power_dbm: i8) -> Result<(u8, u8), RadioError> {
        match power_dbm {
            2..=17 => Ok((0x80 | (power_dbm as u8 - 2), 0x84)),
            18..=20 => Ok((0x80 | (power_dbm as u8 - 5), 0x87)),
            _ => Err(RadioError::InvalidArg),
        }
    }
}

impl<B: SpiBus> RadioHal for Sx127xDriver<B> {
    fn init(&mut self) -> Result<(), RadioError> {
        self.bus.set_reset(true)?;
        self.bus.delay_us(100);
        self.bus.set_reset(false)?;
        self.bus.delay_us(5_000);
        let version = self.read_reg(REG_VERSION)?;
        if version != 0x12 {
            return Err(RadioError::ChipNotFound(version));
        }
        self.modulation = None;
        self.freq_hz = 0;
        self.set_mode(MODE_SLEEP)?;
        self.set_mode(MODE_STANDBY)?;
        self.state = RadioState::Standby;
        Ok(())
    }

    fn set_state(&mut self, state: RadioState) -> Result<(), RadioError> {
        match state {
            RadioState::Tx => Err(RadioError::TxForbidden),
            RadioState::Sleep => {
                self.set_mode(MODE_SLEEP)?;
                self.state = state;
                Ok(())
            }
            RadioState::Standby => {
                self.set_mode(MODE_STANDBY)?;
                self.state = state;
                Ok(())
            }
            RadioState::Fs => {
                self.set_mode(MODE_FSRX)?;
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
        let frf = ((u64::from(hz) << 19) / FXOSC) as u32;
        self.write_reg(REG_FRF_MSB, (frf >> 16) as u8)?;
        self.write_reg(REG_FRF_MSB + 1, (frf >> 8) as u8)?;
        self.write_reg(REG_FRF_MSB + 2, frf as u8)?;
        // Keep the low-frequency-band bit in step with the carrier.
        let op = self.read_reg(REG_OPMODE)?;
        let want = if self.lf() { op | 0x08 } else { op & !0x08 };
        if want != op {
            self.write_reg(REG_OPMODE, want)?;
        }
        Ok(())
    }

    fn set_modulation(&mut self, cfg: &ModulationConfig) -> Result<(), RadioError> {
        match cfg {
            ModulationConfig::Lora { .. } => self.apply_lora(cfg),
            ModulationConfig::Fsk { .. } | ModulationConfig::Ook { .. } => self.apply_fsk_ook(cfg),
            ModulationConfig::Flrc { .. } => Err(RadioError::UnsupportedMode),
        }
    }

    fn start_rx(&mut self) -> Result<(), RadioError> {
        let cfg = self.modulation.ok_or(RadioError::InvalidArg)?;
        match cfg {
            ModulationConfig::Lora { .. } => {
                self.write_reg(REG_LORA_RX_BASE, 0x00)?;
                self.write_reg(REG_LORA_FIFO_PTR, 0x00)?;
                self.write_reg(REG_LORA_IRQ, 0xFF)?;
            }
            _ => {
                self.write_reg(REG_FSK_IRQ1, 0xFF)?;
            }
        }
        self.set_mode(MODE_RX)?;
        self.state = RadioState::Rx;
        Ok(())
    }

    fn poll_rx(&mut self, out: &mut [u8]) -> Result<Option<(usize, RxPacketMeta)>, RadioError> {
        let cfg = self.modulation.ok_or(RadioError::InvalidArg)?;
        match cfg {
            ModulationConfig::Lora { crc_on, .. } => {
                let irq = self.read_reg(REG_LORA_IRQ)?;
                if irq & 0x40 == 0 {
                    return Ok(None);
                }
                self.write_reg(REG_LORA_IRQ, 0xFF)?;
                if irq & 0x20 != 0 {
                    return Err(RadioError::CrcMismatch);
                }
                let n = usize::from(self.read_reg(REG_LORA_RX_NB_BYTES)?);
                if n > out.len() {
                    return Err(RadioError::BufferTooSmall);
                }
                let cur = self.read_reg(REG_LORA_RX_CURRENT)?;
                self.write_reg(REG_LORA_FIFO_PTR, cur)?;
                self.read_fifo(&mut out[..n])?;
                let snr = self.read_reg(REG_LORA_PKT_SNR)? as i8;
                let raw = i16::from(self.read_reg(REG_LORA_PKT_RSSI)?);
                let mut rssi = raw - self.rssi_offset();
                if snr < 0 {
                    rssi += i16::from(snr) / 4;
                }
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
            ModulationConfig::Fsk {
                direct_mode, crc_on, ..
            } => self.poll_fsk(out, direct_mode, crc_on),
            ModulationConfig::Ook { direct_mode, .. } => self.poll_fsk(out, direct_mode, false),
            ModulationConfig::Flrc { .. } => Err(RadioError::UnsupportedMode),
        }
    }

    fn read_rssi_dbm(&mut self) -> Result<i16, RadioError> {
        if self.is_lora() {
            let v = i16::from(self.read_reg(REG_LORA_RSSI)?);
            Ok(v - self.rssi_offset())
        } else {
            let v = i16::from(self.read_reg(REG_FSK_RSSI)?);
            Ok(-(v / 2))
        }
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
        if payload.is_empty() {
            return Err(RadioError::InvalidArg);
        }
        let (pa, dac) = Self::pa_settings(power_dbm)?;
        match cfg {
            ModulationConfig::Lora { .. } => {
                if payload.len() > 255 {
                    return Err(RadioError::PayloadTooLarge);
                }
            }
            ModulationConfig::Fsk { direct_mode, .. } | ModulationConfig::Ook { direct_mode, .. } => {
                if direct_mode {
                    return Err(RadioError::UnsupportedMode);
                }
                if payload.len() > 64 {
                    return Err(RadioError::PayloadTooLarge);
                }
            }
            ModulationConfig::Flrc { .. } => return Err(RadioError::UnsupportedMode),
        }
        duty.check_and_record(now_ms, airtime_ms)?;

        self.set_mode(MODE_STANDBY)?;
        self.write_reg(REG_PA_CONFIG, pa)?;
        self.write_reg(REG_PA_DAC, dac)?;
        let timeout_ms = airtime_ms.saturating_mul(2).saturating_add(100);
        let result = if self.is_lora() {
            self.write_reg(REG_LORA_TX_BASE, 0x00)?;
            self.write_reg(REG_LORA_FIFO_PTR, 0x00)?;
            self.write_fifo(payload)?;
            self.write_reg(REG_LORA_PAYLOAD_LEN, payload.len() as u8)?;
            self.write_reg(REG_LORA_IRQ, 0xFF)?;
            self.set_mode(MODE_TX)?;
            self.wait_flag(REG_LORA_IRQ, 0x08, timeout_ms)
        } else {
            let mut frame = [0u8; 65];
            frame[0] = payload.len() as u8;
            frame[1..=payload.len()].copy_from_slice(payload);
            self.write_fifo(&frame[..=payload.len()])?;
            self.set_mode(MODE_TX)?;
            self.wait_flag(REG_FSK_IRQ2, 0x08, timeout_ms)
        };
        self.set_mode(MODE_STANDBY)?;
        self.state = RadioState::Standby;
        if self.is_lora() {
            self.write_reg(REG_LORA_IRQ, 0xFF)?;
        }
        result
    }
}

impl<B: SpiBus> Sx127xDriver<B> {
    fn poll_fsk(
        &mut self,
        out: &mut [u8],
        direct: bool,
        crc_on: bool,
    ) -> Result<Option<(usize, RxPacketMeta)>, RadioError> {
        if direct {
            // Continuous mode delivers raw bits on DIO2; there is no packet engine.
            return Ok(None);
        }
        let irq2 = self.read_reg(REG_FSK_IRQ2)?;
        if irq2 & 0x04 == 0 {
            return Ok(None);
        }
        if crc_on && irq2 & 0x02 == 0 {
            // CRC failed. Drain the FIFO so the next packet starts clean.
            self.write_reg(REG_FSK_IRQ2, 0x10)?;
            return Err(RadioError::CrcMismatch);
        }
        let mut len = [0u8; 1];
        self.read_fifo(&mut len)?;
        let n = usize::from(len[0]);
        if n > out.len() {
            return Err(RadioError::BufferTooSmall);
        }
        self.read_fifo(&mut out[..n])?;
        let rssi = -(i16::from(self.read_reg(REG_FSK_RSSI)?) / 2);
        Ok(Some((
            n,
            RxPacketMeta {
                rssi_dbm: rssi,
                snr_db_q2: 0,
                lqi: 0,
                crc_ok: crc_on,
                timestamp_us: self.bus.now_us(),
            },
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::duty::DutyCycleLimiter;
    use crate::spi::{MockChipKind, MockSpiBus};
    use crate::TxPermitToken;

    fn driver(v: Sx127xVariant) -> Sx127xDriver<MockSpiBus> {
        let mut d = Sx127xDriver::new(MockSpiBus::new(MockChipKind::Sx1276), v);
        d.init().unwrap();
        d
    }

    fn lora_cfg(sf: u8, bw_hz: u32, cr_denom: u8, implicit_header: bool) -> ModulationConfig {
        ModulationConfig::Lora {
            sf,
            bw_hz,
            cr_denom,
            preamble_syms: 8,
            sync_word: 0x1424,
            implicit_header,
            crc_on: true,
            iq_inverted: false,
        }
    }

    fn lora(sf: u8) -> ModulationConfig {
        lora_cfg(sf, 125_000, 5, sf == 6)
    }

    fn fsk() -> ModulationConfig {
        ModulationConfig::Fsk {
            bitrate_bps: 4_800,
            fdev_hz: 5_000,
            rx_bw_hz: 20_000,
            shaping: GfskShaping::Bt0p5,
            preamble_bytes: 5,
            sync_word: [0x2D, 0xD4, 0, 0, 0, 0, 0, 0],
            sync_len: 2,
            crc_on: true,
            direct_mode: false,
        }
    }

    #[test]
    fn init_detects_wrong_chip() {
        let mut m = MockSpiBus::new(MockChipKind::Sx1276);
        m.bad_version = Some(0x22);
        let mut d = Sx127xDriver::new(m, Sx127xVariant::Sx1276);
        assert_eq!(d.init(), Err(RadioError::ChipNotFound(0x22)));
    }

    #[test]
    fn frequency_programming_and_bands() {
        let mut d = driver(Sx127xVariant::Sx1276);
        d.set_frequency_hz(868_100_000).unwrap();
        let b = d.bus();
        assert_eq!(&b.regs[6..9], &[0xD9, 0x06, 0x66]);
        // High band: LowFrequencyModeOn clear.
        assert_eq!(b.regs[1] & 0x08, 0);
        d.set_frequency_hz(433_920_000).unwrap();
        assert_eq!(d.bus().regs[1] & 0x08, 0x08);
        assert_eq!(d.set_frequency_hz(600_000_000), Err(RadioError::FrequencyOutOfRange));
        assert_eq!(d.set_frequency_hz(1_100_000_000), Err(RadioError::FrequencyOutOfRange));
    }

    #[test]
    fn sx1278_rejects_868_and_915() {
        let mut d = driver(Sx127xVariant::Sx1278);
        assert_eq!(d.set_frequency_hz(868_000_000), Err(RadioError::FrequencyOutOfRange));
        assert_eq!(d.set_frequency_hz(915_000_000), Err(RadioError::FrequencyOutOfRange));
        d.set_frequency_hz(433_000_000).unwrap();
        d.set_frequency_hz(525_000_000).unwrap();
        assert_eq!(d.set_frequency_hz(525_000_001), Err(RadioError::FrequencyOutOfRange));
    }

    #[test]
    fn sx1277_rejects_sf10_to_12() {
        let mut d = driver(Sx127xVariant::Sx1277);
        for sf in 10..=12 {
            assert_eq!(d.set_modulation(&lora(sf)), Err(RadioError::UnsupportedMode));
        }
        d.set_modulation(&lora(9)).unwrap();
        d.set_modulation(&lora(7)).unwrap();
    }

    #[test]
    fn lora_register_values() {
        let mut d = driver(Sx127xVariant::Sx1276);
        d.set_frequency_hz(868_100_000).unwrap();
        d.set_modulation(&lora(11)).unwrap();
        let r = &d.bus().regs;
        assert_eq!(r[1] & 0x87, 0x81, "LoRa standby");
        assert_eq!(r[0x1D], 0x72); // BW125, CR4/5, explicit
        assert_eq!(r[0x1E], 0xB4); // SF11, CRC on
        assert_eq!(r[0x26], 0x0C); // LDRO + AGC auto
        assert_eq!(r[0x39], 0x12);
        assert_eq!(r[0x31] & 7, 3);
        assert_eq!(r[0x37], 0x0A);
    }

    #[test]
    fn sf6_needs_implicit_header_and_detection_tweaks() {
        let mut d = driver(Sx127xVariant::Sx1276);
        let bad = lora_cfg(6, 125_000, 5, false);
        assert_eq!(d.set_modulation(&bad), Err(RadioError::InvalidArg));
        d.set_modulation(&lora(6)).unwrap();
        assert_eq!(d.bus().regs[0x31] & 7, 5);
        assert_eq!(d.bus().regs[0x37], 0x0C);
        assert_eq!(d.bus().regs[0x1D] & 1, 1);
    }

    #[test]
    fn invalid_lora_args() {
        let mut d = driver(Sx127xVariant::Sx1276);
        let bad_bw = lora_cfg(7, 100_000, 5, false);
        assert_eq!(d.set_modulation(&bad_bw), Err(RadioError::BandwidthOutOfRange));
        let bad_cr = lora_cfg(7, 125_000, 9, false);
        assert_eq!(d.set_modulation(&bad_cr), Err(RadioError::InvalidArg));
        assert_eq!(d.set_modulation(&lora(13)), Err(RadioError::InvalidArg));
    }

    #[test]
    fn flrc_is_unsupported() {
        let mut d = driver(Sx127xVariant::Sx1276);
        let f = ModulationConfig::Flrc {
            bitrate_bps: 1_000_000,
            cr: 0,
            shaping: GfskShaping::None,
            sync_word: [0; 4],
        };
        assert_eq!(d.set_modulation(&f), Err(RadioError::UnsupportedMode));
    }

    #[test]
    fn set_state_tx_is_forbidden() {
        let mut d = driver(Sx127xVariant::Sx1276);
        assert_eq!(d.set_state(RadioState::Tx), Err(RadioError::TxForbidden));
        d.set_state(RadioState::Sleep).unwrap();
        assert_eq!(d.state(), RadioState::Sleep);
    }

    #[test]
    fn fsk_register_values() {
        let mut d = driver(Sx127xVariant::Sx1276);
        d.set_frequency_hz(868_000_000).unwrap();
        d.set_modulation(&fsk()).unwrap();
        let r = &d.bus().regs;
        assert_eq!(((r[2] as u32) << 8) | r[3] as u32, 6_666); // 32 MHz / 4800
        assert_eq!(((r[4] as u32) << 8) | r[5] as u32, 81); // 5 kHz / 61.035 Hz
        assert_eq!(r[0x0A] >> 5, 2);
        assert_eq!(r[0x27], 0x91);
        assert_eq!(&r[0x28..0x2A], &[0x2D, 0xD4]);
        assert_eq!(r[0x30], 0x90);
        assert_eq!(r[0x31], 0x40);
        // Smallest RxBw >= 20 kHz is 20.83 kHz (mantissa 24, exponent 4).
        let bw = FXOSC / (match r[0x12] >> 3 { 0 => 16, 1 => 20, _ => 24 } << ((r[0x12] & 7) + 2));
        assert!((20_000..=26_000).contains(&bw), "bw {bw}");
    }

    #[test]
    fn ook_and_direct_mode() {
        let mut d = driver(Sx127xVariant::Sx1276);
        d.set_frequency_hz(433_920_000).unwrap();
        let ook = ModulationConfig::Ook {
            bitrate_bps: 4_000,
            rx_bw_hz: 50_000,
            threshold_db: 0,
            direct_mode: true,
        };
        d.set_modulation(&ook).unwrap();
        assert_eq!(d.bus().regs[1] & 0x60, 0x20);
        assert_eq!(d.bus().regs[0x31] & 0x40, 0, "continuous mode");
        assert_eq!(d.bus().regs[0x14], 0x28);
        let mut out = [0u8; 8];
        d.start_rx().unwrap();
        assert_eq!(d.poll_rx(&mut out), Ok(None));
        assert_eq!(
            d.transmit(&TxPermitToken::acquire_lab_only(), &mut DutyCycleLimiter::with_duty_bp(100).unwrap(), 0, 10, 10, &[1]),
            Err(RadioError::UnsupportedMode)
        );
    }

    #[test]
    fn fsk_bandwidth_out_of_range() {
        let mut d = driver(Sx127xVariant::Sx1276);
        let mut c = fsk();
        if let ModulationConfig::Fsk { rx_bw_hz, .. } = &mut c {
            *rx_bw_hz = 400_000;
        }
        assert_eq!(d.set_modulation(&c), Err(RadioError::BandwidthOutOfRange));
    }

    #[test]
    fn lora_rx_packet_and_crc_error() {
        let mut d = driver(Sx127xVariant::Sx1276);
        d.set_frequency_hz(868_100_000).unwrap();
        d.set_modulation(&lora(7)).unwrap();
        d.start_rx().unwrap();
        let mut out = [0u8; 32];
        assert_eq!(d.poll_rx(&mut out), Ok(None));
        {
            let b = d.bus_mut();
            b.rx_fifo[..4].copy_from_slice(&[1, 2, 3, 4]);
            b.regs[0x13] = 4;
            b.regs[0x10] = 0;
            b.regs[0x19] = (-20i8) as u8; // SNR -5 dB
            b.regs[0x1A] = 100;
            b.regs[0x12] = 0x40;
        }
        let (n, meta) = d.poll_rx(&mut out).unwrap().unwrap();
        assert_eq!(&out[..n], &[1, 2, 3, 4]);
        assert_eq!(meta.snr_db_q2, -20);
        assert_eq!(meta.rssi_dbm, 100 - 157 - 5);
        assert!(meta.crc_ok);
        assert_eq!(d.poll_rx(&mut out), Ok(None), "IRQ cleared");
        d.bus_mut().regs[0x12] = 0x40 | 0x20;
        assert_eq!(d.poll_rx(&mut out), Err(RadioError::CrcMismatch));
        d.bus_mut().regs[0x13] = 40;
        d.bus_mut().regs[0x12] = 0x40;
        let mut tiny = [0u8; 4];
        assert_eq!(d.poll_rx(&mut tiny), Err(RadioError::BufferTooSmall));
    }

    #[test]
    fn fsk_rx_packet() {
        let mut d = driver(Sx127xVariant::Sx1276);
        d.set_frequency_hz(868_000_000).unwrap();
        d.set_modulation(&fsk()).unwrap();
        d.start_rx().unwrap();
        d.bus_mut().load_rx(&[3, 0xAA, 0xBB, 0xCC]);
        d.bus_mut().regs[0x3F] = 0x04 | 0x02;
        d.bus_mut().regs[0x11] = 140;
        let mut out = [0u8; 16];
        let (n, meta) = d.poll_rx(&mut out).unwrap().unwrap();
        assert_eq!(&out[..n], &[0xAA, 0xBB, 0xCC]);
        assert_eq!(meta.rssi_dbm, -70);
        d.bus_mut().regs[0x3F] = 0x04; // payload ready, CRC bad
        assert_eq!(d.poll_rx(&mut out), Err(RadioError::CrcMismatch));
    }

    #[test]
    fn transmit_lora_records_duty_and_fills_fifo() {
        let mut d = driver(Sx127xVariant::Sx1276);
        d.set_frequency_hz(868_100_000).unwrap();
        d.set_modulation(&lora(7)).unwrap();
        let mut duty = DutyCycleLimiter::with_duty_bp(100).unwrap();
        let permit = TxPermitToken::acquire_lab_only();
        d.transmit(&permit, &mut duty, 1_000, 60, 14, b"hello").unwrap();
        assert_eq!(&d.bus().tx_fifo[..5], b"hello");
        assert_eq!(d.bus().regs[0x22], 5);
        assert_eq!(d.bus().regs[0x09], 0x80 | 12);
        assert_eq!(d.bus().regs[0x4D], 0x84);
        assert_eq!(d.bus().tx_count, 1);
        assert_eq!(duty.active_events(1_000), 1);
        assert_eq!(d.state(), RadioState::Standby);
        // 20 dBm needs the high-power DAC.
        d.transmit(&permit, &mut duty, 2_000, 60, 20, b"x").unwrap();
        assert_eq!(d.bus().regs[0x4D], 0x87);
        assert_eq!(d.bus().regs[0x09], 0x80 | 15);
    }

    #[test]
    fn transmit_refused_by_duty_leaves_radio_untouched() {
        let mut d = driver(Sx127xVariant::Sx1276);
        d.set_frequency_hz(868_100_000).unwrap();
        d.set_modulation(&lora(7)).unwrap();
        let mut duty = DutyCycleLimiter::with_duty_bp(10).unwrap(); // 3.6 s per hour
        let permit = TxPermitToken::acquire_lab_only();
        let before = d.bus().txn_count;
        let e = d.transmit(&permit, &mut duty, 0, 4_000, 14, b"x").unwrap_err();
        assert!(matches!(e, RadioError::DutyCycleExceeded { .. }));
        assert_eq!(d.bus().txn_count, before);
        assert_eq!(d.bus().tx_count, 0);
    }

    #[test]
    fn transmit_validates_and_times_out() {
        let mut d = driver(Sx127xVariant::Sx1276);
        d.set_frequency_hz(868_100_000).unwrap();
        d.set_modulation(&lora(7)).unwrap();
        let mut duty = DutyCycleLimiter::with_duty_bp(10_000).unwrap();
        let permit = TxPermitToken::acquire_lab_only();
        assert_eq!(d.transmit(&permit, &mut duty, 0, 10, 1, b"x"), Err(RadioError::InvalidArg));
        assert_eq!(d.transmit(&permit, &mut duty, 0, 10, 14, &[]), Err(RadioError::InvalidArg));
        assert_eq!(duty.active_events(0), 0);
        d.bus_mut().tx_stuck = true;
        assert_eq!(d.transmit(&permit, &mut duty, 0, 10, 14, b"x"), Err(RadioError::Timeout));
        assert_eq!(d.state(), RadioState::Standby);
    }

    #[test]
    fn transmit_fsk_prefixes_length() {
        let mut d = driver(Sx127xVariant::Sx1276);
        d.set_frequency_hz(868_000_000).unwrap();
        d.set_modulation(&fsk()).unwrap();
        let mut duty = DutyCycleLimiter::with_duty_bp(10_000).unwrap();
        let permit = TxPermitToken::acquire_lab_only();
        d.transmit(&permit, &mut duty, 0, 10, 10, &[9, 8, 7]).unwrap();
        assert_eq!(&d.bus().tx_fifo[..4], &[3, 9, 8, 7]);
        let big = [0u8; 65];
        assert_eq!(d.transmit(&permit, &mut duty, 5, 10, 10, &big), Err(RadioError::PayloadTooLarge));
    }

    #[test]
    fn rssi_reads() {
        let mut d = driver(Sx127xVariant::Sx1276);
        d.set_frequency_hz(868_000_000).unwrap();
        d.set_modulation(&fsk()).unwrap();
        d.bus_mut().regs[0x11] = 200;
        assert_eq!(d.read_rssi_dbm(), Ok(-100));
        d.set_modulation(&lora(7)).unwrap();
        d.bus_mut().regs[0x1B] = 120;
        assert_eq!(d.read_rssi_dbm(), Ok(120 - 157));
    }
}
