//! Texas Instruments CC1101 driver (2-FSK, GFSK and ASK/OOK).
//!
//! Register addresses, strobes and sub-band limits follow the public CC1101
//! datasheet. LoRa and FLRC are not supported by this hardware.

use crate::hal::{GfskShaping, ModulationConfig, RadioHal, RadioState, RxPacketMeta};
use crate::spi::SpiBus;
use crate::RadioError;

const FXOSC: u64 = 26_000_000;

const REG_IOCFG2: u8 = 0x00;
const REG_IOCFG0: u8 = 0x02;
const REG_PKTLEN: u8 = 0x06;
const REG_PKTCTRL1: u8 = 0x07;
const REG_PKTCTRL0: u8 = 0x08;
const REG_SYNC1: u8 = 0x04;
const REG_SYNC0: u8 = 0x05;
const REG_FREQ2: u8 = 0x0D;
const REG_MDMCFG4: u8 = 0x10;
const REG_MDMCFG3: u8 = 0x11;
const REG_MDMCFG2: u8 = 0x12;
const REG_MDMCFG1: u8 = 0x13;
const REG_DEVIATN: u8 = 0x15;
const REG_MCSM0: u8 = 0x18;
const REG_FOCCFG: u8 = 0x19;
const REG_FREND0: u8 = 0x22;
#[cfg(any(test, feature = "tx-lab"))]
const REG_PATABLE: u8 = 0x3E;
const REG_FIFO: u8 = 0x3F;

const REG_VERSION: u8 = 0x31;
const REG_RSSI: u8 = 0x34;
const REG_MARCSTATE: u8 = 0x35;
const REG_RXBYTES: u8 = 0x3B;

const STROBE_SRES: u8 = 0x30;
const STROBE_SRX: u8 = 0x34;
#[cfg(any(test, feature = "tx-lab"))]
const STROBE_STX: u8 = 0x35;
const STROBE_SIDLE: u8 = 0x36;
const STROBE_SFRX: u8 = 0x3A;
const STROBE_SFTX: u8 = 0x3B;

const MARC_RXFIFO_OVERFLOW: u8 = 0x11;
const MARC_TXFIFO_UNDERFLOW: u8 = 0x16;

/// Exact CC1101 tuning sub-bands from the datasheet.
fn frequency_ok(hz: u32) -> bool {
    const MHZ: u32 = 1_000_000;
    (300 * MHZ..=348 * MHZ).contains(&hz)
        || (387 * MHZ..=464 * MHZ).contains(&hz)
        || (779 * MHZ..=928 * MHZ).contains(&hz)
}

/// Encodes a data rate as `(DRATE_E, DRATE_M)` for the CC1101 oscillator.
fn drate_params(bps: u32) -> Result<(u8, u8), RadioError> {
    if !(600..=600_000).contains(&bps) {
        return Err(RadioError::InvalidArg);
    }
    let mut best: Option<(u32, u8, u8)> = None;
    for e in 0..=15u8 {
        let num = u64::from(bps) * (1u64 << (28 - e));
        let m_raw = (num + FXOSC / 2) / FXOSC;
        if (256..=511).contains(&m_raw) {
            let m = (m_raw - 256) as u8;
            let actual = ((u64::from(m) + 256) * FXOSC / (1u64 << (28 - e))) as u32;
            let err = actual.abs_diff(bps);
            if best.is_none_or(|(be, _, _)| err < be) {
                best = Some((err, e, m));
            }
        }
    }
    best.map(|(_, e, m)| (e, m)).ok_or(RadioError::InvalidArg)
}

/// Encodes a channel filter bandwidth as `(CHANBW_E << 6) | (CHANBW_M << 4)`.
fn rx_bw_code(bw_hz: u32) -> Result<u8, RadioError> {
    let mut best: Option<(u32, u8)> = None;
    for e in 0..=3u8 {
        for m in 0..=3u8 {
            let denom = 8u64 * (4 + u64::from(m)) * (1u64 << e);
            let bw = (FXOSC / denom) as u32;
            if bw >= bw_hz && best.is_none_or(|(b, _)| bw < b) {
                best = Some((bw, (e << 6) | (m << 4)));
            }
        }
    }
    best.map(|(_, c)| c).ok_or(RadioError::BandwidthOutOfRange)
}

/// Encodes frequency deviation as `(DEVIATION_E << 4) | DEVIATION_M`.
fn deviation_code(fdev_hz: u32) -> Result<u8, RadioError> {
    if fdev_hz == 0 {
        return Err(RadioError::InvalidArg);
    }
    let mut best: Option<(u32, u8)> = None;
    for e in 0..=7u8 {
        for m in 0..=7u8 {
            let fdev = (FXOSC * (8 + u64::from(m)) * (1u64 << e) / (1u64 << 17)) as u32;
            let err = fdev.abs_diff(fdev_hz);
            if best.is_none_or(|(be, _)| err < be) {
                best = Some((err, (e << 4) | m));
            }
        }
    }
    best.map(|(_, c)| c).ok_or(RadioError::InvalidArg)
}

/// Converts a CC1101 raw RSSI register byte to dBm.
fn rssi_to_dbm(raw: u8) -> i16 {
    let signed = if raw >= 128 {
        i16::from(raw) - 256
    } else {
        i16::from(raw)
    };
    signed / 2 - 74
}

/// Maps requested output power (dBm) to a conservative single-byte PA table value.
#[cfg(any(test, feature = "tx-lab"))]
fn pa_code(power_dbm: i8) -> Result<u8, RadioError> {
    let code = match power_dbm {
        -30..=-21 => 0x03,
        -20..=-16 => 0x0E,
        -15..=-11 => 0x1E,
        -10..=-6 => 0x27,
        -5..=-1 => 0x38,
        0..=4 => 0x50,
        5..=7 => 0x84,
        8..=10 => 0xC0,
        _ => return Err(RadioError::InvalidArg),
    };
    Ok(code)
}

/// CC1101 driver over an [`SpiBus`].
#[derive(Debug)]
pub struct Cc1101Driver<B: SpiBus> {
    bus: B,
    modulation: Option<ModulationConfig>,
    state: RadioState,
    direct_mode: bool,
    crc_on: bool,
}

impl<B: SpiBus> Cc1101Driver<B> {
    /// Wraps a bus. Call [`RadioHal::init`] before use.
    pub fn new(bus: B) -> Self {
        Self {
            bus,
            modulation: None,
            state: RadioState::Sleep,
            direct_mode: false,
            crc_on: false,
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

    fn strobe(&mut self, s: u8) -> Result<(), RadioError> {
        self.bus.write(&[s])
    }

    fn write_reg(&mut self, addr: u8, val: u8) -> Result<(), RadioError> {
        self.bus.write(&[addr & 0x3F, val])
    }

    fn write_burst(&mut self, addr: u8, data: &[u8]) -> Result<(), RadioError> {
        if data.len() > 64 {
            return Err(RadioError::PayloadTooLarge);
        }
        let mut tx = [0u8; 65];
        tx[0] = (addr & 0x3F) | 0x40;
        tx[1..=data.len()].copy_from_slice(data);
        self.bus.write(&tx[..=data.len()])
    }

    fn read_status(&mut self, addr: u8) -> Result<u8, RadioError> {
        let mut rx = [0u8; 2];
        // Status registers are distinguished from strobes by the burst bit (0xC0).
        self.bus.transfer(&[(addr & 0x3F) | 0xC0, 0], &mut rx)?;
        Ok(rx[1])
    }

    fn read_fifo(&mut self, out: &mut [u8]) -> Result<(), RadioError> {
        let n = out.len();
        if n > 64 {
            return Err(RadioError::PayloadTooLarge);
        }
        let mut tx = [0u8; 65];
        let mut rx = [0u8; 65];
        tx[0] = REG_FIFO | 0xC0;
        self.bus.transfer(&tx[..=n], &mut rx[..=n])?;
        out.copy_from_slice(&rx[1..=n]);
        Ok(())
    }

    fn recover_fifo_if_needed(&mut self) -> Result<bool, RadioError> {
        let marc = self.read_status(REG_MARCSTATE)? & 0x1F;
        if marc == MARC_RXFIFO_OVERFLOW {
            self.strobe(STROBE_SIDLE)?;
            self.strobe(STROBE_SFRX)?;
            self.strobe(STROBE_SRX)?;
            self.state = RadioState::Rx;
            return Ok(true);
        }
        if marc == MARC_TXFIFO_UNDERFLOW {
            self.strobe(STROBE_SIDLE)?;
            self.strobe(STROBE_SFTX)?;
            self.state = RadioState::Standby;
            return Ok(true);
        }
        Ok(false)
    }
}

impl<B: SpiBus> RadioHal for Cc1101Driver<B> {
    fn init(&mut self) -> Result<(), RadioError> {
        self.bus.set_reset(true)?;
        self.bus.delay_us(100);
        self.bus.set_reset(false)?;
        self.bus.delay_us(1_000);
        self.strobe(STROBE_SRES)?;
        self.bus.delay_us(1_000);
        let ver = self.read_status(REG_VERSION)?;
        if ver == 0x00 || ver == 0xFF {
            return Err(RadioError::ChipNotFound(ver));
        }
        self.strobe(STROBE_SIDLE)?;
        self.strobe(STROBE_SFRX)?;
        self.strobe(STROBE_SFTX)?;
        // Auto-calibrate when transitioning from IDLE to RX or TX.
        self.write_reg(REG_MCSM0, 0x18)?;
        self.write_reg(REG_FOCCFG, 0x16)?;
        self.write_reg(REG_PKTLEN, 61)?;
        self.write_reg(REG_PKTCTRL1, 0x04)?; // append status bytes
        self.modulation = None;
        self.direct_mode = false;
        self.crc_on = false;
        self.state = RadioState::Standby;
        Ok(())
    }

    fn set_state(&mut self, state: RadioState) -> Result<(), RadioError> {
        match state {
            RadioState::Tx => Err(RadioError::TxForbidden),
            RadioState::Sleep => {
                self.strobe(STROBE_SIDLE)?;
                self.state = RadioState::Sleep;
                Ok(())
            }
            RadioState::Standby => {
                self.strobe(STROBE_SIDLE)?;
                self.state = RadioState::Standby;
                Ok(())
            }
            RadioState::Fs => {
                self.strobe(STROBE_SIDLE)?;
                self.state = RadioState::Fs;
                Ok(())
            }
            RadioState::Rx => self.start_rx(),
        }
    }

    fn set_frequency_hz(&mut self, hz: u32) -> Result<(), RadioError> {
        if !frequency_ok(hz) {
            return Err(RadioError::FrequencyOutOfRange);
        }
        let freq = ((u64::from(hz) << 16) / FXOSC) as u32;
        self.write_burst(
            REG_FREQ2,
            &[(freq >> 16) as u8, (freq >> 8) as u8, freq as u8],
        )
    }

    fn set_modulation(&mut self, cfg: &ModulationConfig) -> Result<(), RadioError> {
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
            } => {
                let mod_fmt = match shaping {
                    GfskShaping::None => 0x00, // 2-FSK
                    GfskShaping::Bt0p5 | GfskShaping::Bt0p3 | GfskShaping::Bt0p7 | GfskShaping::Bt1p0 => {
                        0x10 // GFSK
                    }
                };
                if sync_len > 4 {
                    return Err(RadioError::InvalidArg);
                }
                let (dr_e, dr_m) = drate_params(bitrate_bps)?;
                let bw = rx_bw_code(rx_bw_hz)?;
                let dev = deviation_code(fdev_hz)?;
                let sync_mode = if sync_len == 0 { 0x00 } else { 0x02 }; // 16/16 sync word
                let num_preamble = match preamble_bytes {
                    0..=2 => 0,
                    3 => 1,
                    4 => 2,
                    5..=6 => 3,
                    7..=8 => 4,
                    9..=12 => 5,
                    13..=16 => 6,
                    _ => 7,
                };
                self.write_reg(REG_MDMCFG4, bw | dr_e)?;
                self.write_reg(REG_MDMCFG3, dr_m)?;
                self.write_reg(REG_MDMCFG2, mod_fmt | sync_mode)?;
                self.write_reg(REG_MDMCFG1, num_preamble << 4)?;
                self.write_reg(REG_DEVIATN, dev)?;
                if sync_len >= 2 {
                    self.write_reg(REG_SYNC1, sync_word[0])?;
                    self.write_reg(REG_SYNC0, sync_word[1])?;
                }
                self.write_reg(REG_FREND0, 0x10)?; // PA_POWER = 0
                if direct_mode {
                    // Asynchronous serial direct mode: raw demodulated bits on GDO0.
                    self.write_reg(REG_PKTCTRL0, 0x32)?;
                    self.write_reg(REG_IOCFG0, 0x0D)?;
                    self.write_reg(REG_IOCFG2, 0x0D)?;
                } else {
                    let pkt = 0x01 | if crc_on { 0x04 } else { 0x00 }; // variable length
                    self.write_reg(REG_PKTCTRL0, pkt)?;
                }
                self.modulation = Some(*cfg);
                self.direct_mode = direct_mode;
                self.crc_on = crc_on;
                Ok(())
            }
            ModulationConfig::Ook {
                bitrate_bps,
                rx_bw_hz,
                threshold_db: _,
                direct_mode,
            } => {
                let (dr_e, dr_m) = drate_params(bitrate_bps)?;
                let bw = rx_bw_code(rx_bw_hz)?;
                self.write_reg(REG_MDMCFG4, bw | dr_e)?;
                self.write_reg(REG_MDMCFG3, dr_m)?;
                self.write_reg(REG_MDMCFG2, 0x30)?; // ASK/OOK, no preamble/sync
                self.write_reg(REG_FREND0, 0x11)?; // PA_POWER = 1 for OOK
                if direct_mode {
                    self.write_reg(REG_PKTCTRL0, 0x32)?;
                    self.write_reg(REG_IOCFG0, 0x0D)?;
                } else {
                    self.write_reg(REG_PKTCTRL0, 0x01)?;
                }
                self.modulation = Some(*cfg);
                self.direct_mode = direct_mode;
                self.crc_on = false;
                Ok(())
            }
            ModulationConfig::Lora { .. } | ModulationConfig::Flrc { .. } => {
                Err(RadioError::UnsupportedMode)
            }
        }
    }

    fn start_rx(&mut self) -> Result<(), RadioError> {
        if self.modulation.is_none() {
            return Err(RadioError::InvalidArg);
        }
        self.strobe(STROBE_SIDLE)?;
        self.strobe(STROBE_SFRX)?;
        self.strobe(STROBE_SRX)?;
        self.state = RadioState::Rx;
        Ok(())
    }

    fn poll_rx(&mut self, out: &mut [u8]) -> Result<Option<(usize, RxPacketMeta)>, RadioError> {
        if self.modulation.is_none() {
            return Err(RadioError::InvalidArg);
        }
        if self.direct_mode {
            return Ok(None);
        }
        if self.recover_fifo_if_needed()? {
            return Ok(None);
        }
        let rxbytes = self.read_status(REG_RXBYTES)?;
        if rxbytes & 0x80 != 0 {
            self.strobe(STROBE_SIDLE)?;
            self.strobe(STROBE_SFRX)?;
            self.strobe(STROBE_SRX)?;
            return Ok(None);
        }
        let avail = usize::from(rxbytes & 0x7F);
        if avail == 0 {
            return Ok(None);
        }
        let mut len_buf = [0u8; 1];
        self.read_fifo(&mut len_buf)?;
        let n = usize::from(len_buf[0]);
        if n > 61 || n > out.len() {
            self.strobe(STROBE_SFRX)?;
            return Err(if n > out.len() {
                RadioError::BufferTooSmall
            } else {
                RadioError::PayloadTooLarge
            });
        }
        if avail < n + 1 {
            // Wait until the full payload is in the FIFO (or next poll).
            return Ok(None);
        }
        self.read_fifo(&mut out[..n])?;
        let mut meta = RxPacketMeta {
            rssi_dbm: rssi_to_dbm(self.read_status(REG_RSSI)?),
            snr_db_q2: 0,
            lqi: 0,
            crc_ok: self.crc_on,
            timestamp_us: self.bus.now_us(),
        };
        // Read appended RSSI + LQI/CRC_OK status bytes when present.
        if avail >= n + 3 {
            let mut st = [0u8; 2];
            self.read_fifo(&mut st)?;
            meta.rssi_dbm = rssi_to_dbm(st[0]);
            meta.lqi = st[1] & 0x7F;
            let crc_ok = st[1] & 0x80 != 0;
            if self.crc_on && !crc_ok {
                return Err(RadioError::CrcMismatch);
            }
            meta.crc_ok = crc_ok;
        }
        Ok(Some((n, meta)))
    }

    fn read_rssi_dbm(&mut self) -> Result<i16, RadioError> {
        Ok(rssi_to_dbm(self.read_status(REG_RSSI)?))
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
        if self.direct_mode {
            return Err(RadioError::UnsupportedMode);
        }
        if payload.is_empty() {
            return Err(RadioError::InvalidArg);
        }
        if payload.len() > 61 {
            return Err(RadioError::PayloadTooLarge);
        }
        let pa = pa_code(power_dbm)?;
        duty.check_and_record(now_ms, airtime_ms)?;

        self.strobe(STROBE_SIDLE)?;
        self.strobe(STROBE_SFTX)?;
        if matches!(cfg, ModulationConfig::Ook { .. }) {
            self.write_burst(REG_PATABLE, &[0x00, pa])?;
        } else {
            self.write_reg(REG_PATABLE, pa)?;
        }
        let mut frame = [0u8; 62];
        frame[0] = payload.len() as u8;
        frame[1..=payload.len()].copy_from_slice(payload);
        self.write_burst(REG_FIFO, &frame[..=payload.len()])?;
        self.strobe(STROBE_STX)?;
        self.state = RadioState::Tx;
        let timeout_ms = airtime_ms.saturating_mul(2).saturating_add(100);
        let mut done = false;
        for _ in 0..=timeout_ms {
            let marc = self.read_status(REG_MARCSTATE)? & 0x1F;
            if marc == 0x01 {
                done = true;
                break;
            }
            self.bus.delay_us(1_000);
        }
        self.strobe(STROBE_SIDLE)?;
        self.state = RadioState::Standby;
        if done {
            Ok(())
        } else {
            Err(RadioError::Timeout)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::duty::DutyCycleLimiter;
    use crate::spi::{MockChipKind, MockSpiBus};
    use crate::TxPermitToken;

    fn driver() -> Cc1101Driver<MockSpiBus> {
        let mut d = Cc1101Driver::new(MockSpiBus::new(MockChipKind::Cc1101));
        d.init().unwrap();
        d
    }

    fn fsk(shaping: GfskShaping, direct_mode: bool) -> ModulationConfig {
        ModulationConfig::Fsk {
            bitrate_bps: 38_400,
            fdev_hz: 20_000,
            rx_bw_hz: 100_000,
            shaping,
            preamble_bytes: 4,
            sync_word: [0xD3, 0x91, 0, 0, 0, 0, 0, 0],
            sync_len: 2,
            crc_on: true,
            direct_mode,
        }
    }

    #[test]
    fn init_checks_version_and_resets() {
        let d = driver();
        assert_eq!(d.state(), RadioState::Standby);
        assert!(d.bus().saw_opcode(STROBE_SRES));
        let mut m = MockSpiBus::new(MockChipKind::Cc1101);
        m.bad_version = Some(0x00);
        assert_eq!(Cc1101Driver::new(m).init(), Err(RadioError::ChipNotFound(0x00)));
    }

    #[test]
    fn sub_bands_and_inter_band_gaps_rejected() {
        let mut d = driver();
        d.set_frequency_hz(315_000_000).unwrap();
        d.set_frequency_hz(433_920_000).unwrap();
        d.set_frequency_hz(868_300_000).unwrap();
        // 433.92 MHz * 2^16 / 26 MHz = 0x10B071.
        d.set_frequency_hz(433_920_000).unwrap();
        assert_eq!(&d.bus().regs[0x0D..0x10], &[0x10, 0xB0, 0x71]);
        for bad in [299_999_999, 348_000_001, 370_000_000, 386_999_999, 464_000_001, 500_000_000, 778_999_999, 928_000_001] {
            assert_eq!(d.set_frequency_hz(bad), Err(RadioError::FrequencyOutOfRange), "{bad} Hz");
        }
    }

    #[test]
    fn modulations_and_rejections() {
        let mut d = driver();
        d.set_modulation(&fsk(GfskShaping::None, false)).unwrap();
        assert_eq!(d.bus().regs[REG_MDMCFG2 as usize] & 0x70, 0x00);
        d.set_modulation(&fsk(GfskShaping::Bt0p5, false)).unwrap();
        assert_eq!(d.bus().regs[REG_MDMCFG2 as usize] & 0x70, 0x10);
        assert_eq!(d.bus().regs[REG_PKTCTRL0 as usize], 0x05);
        d.set_modulation(&ModulationConfig::Ook {
            bitrate_bps: 4_800,
            rx_bw_hz: 100_000,
            threshold_db: 0,
            direct_mode: true,
        })
        .unwrap();
        assert_eq!(d.bus().regs[REG_MDMCFG2 as usize], 0x30);
        assert_eq!(d.bus().regs[REG_PKTCTRL0 as usize], 0x32);
        let lora = ModulationConfig::Lora {
            sf: 7,
            bw_hz: 125_000,
            cr_denom: 5,
            preamble_syms: 8,
            sync_word: 0x12,
            implicit_header: false,
            crc_on: true,
            iq_inverted: false,
        };
        assert_eq!(d.set_modulation(&lora), Err(RadioError::UnsupportedMode));
    }

    #[test]
    fn rx_overflow_recovery_via_sfrx() {
        let mut d = driver();
        d.set_modulation(&fsk(GfskShaping::Bt0p5, false)).unwrap();
        d.start_rx().unwrap();
        d.bus_mut().rx_overflow = true;
        let mut out = [0u8; 16];
        assert_eq!(d.poll_rx(&mut out), Ok(None));
        assert!(!d.bus().rx_overflow, "SFRX cleared overflow");
        assert!(d.bus().saw_opcode(STROBE_SFRX));
        assert_eq!(d.state(), RadioState::Rx);
    }

    #[test]
    fn rx_packet_and_crc_check() {
        let mut d = driver();
        d.set_modulation(&fsk(GfskShaping::Bt0p5, false)).unwrap();
        d.start_rx().unwrap();
        d.bus_mut().load_rx(&[3, 0x11, 0x22, 0x33, 0xE0, 0xAA]); // CRC_OK=1, LQI=0x2A
        let mut out = [0u8; 16];
        let (n, meta) = d.poll_rx(&mut out).unwrap().unwrap();
        assert_eq!(&out[..n], &[0x11, 0x22, 0x33]);
        assert!(meta.crc_ok);
        assert_eq!(meta.lqi, 0x2A);
        assert_eq!(meta.rssi_dbm, -16 - 74);
        d.bus_mut().load_rx(&[2, 0xAA, 0xBB, 0x00, 0x10]); // CRC_OK=0
        assert_eq!(d.poll_rx(&mut out), Err(RadioError::CrcMismatch));
    }

    #[test]
    fn tx_forbidden_and_transmit_flow() {
        let mut d = driver();
        assert_eq!(d.set_state(RadioState::Tx), Err(RadioError::TxForbidden));
        d.set_frequency_hz(433_920_000).unwrap();
        d.set_modulation(&fsk(GfskShaping::Bt0p5, false)).unwrap();
        let mut duty = DutyCycleLimiter::with_duty_bp(100).unwrap();
        let permit = TxPermitToken::acquire_lab_only();
        d.transmit(&permit, &mut duty, 0, 20, 10, b"cc11").unwrap();
        assert_eq!(&d.bus().tx_fifo[..5], &[4, b'c', b'c', b'1', b'1']);
        assert_eq!(d.bus().tx_count, 1);
        assert_eq!(d.state(), RadioState::Standby);
        assert_eq!(d.transmit(&permit, &mut duty, 10, 20, 15, b"x"), Err(RadioError::InvalidArg));
    }
}
