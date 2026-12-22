//! RP002-1.0.4 regional parameters: EU868, AU915 and US915.

use crate::LorawanError;

/// Active regional plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegionPlan {
    /// Europe 863-870 MHz (ETSI sub-band duty limits).
    Eu868,
    /// Australia 915-928 MHz.
    Au915,
    /// North America 902-928 MHz.
    Us915,
}

/// ETSI EN 300 220 sub-bands for EU868.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Eu868SubBand {
    /// g (868.0-868.6 MHz): 1.0 % (100 bp).
    G,
    /// g1 (868.7-869.2 MHz): 0.1 % (10 bp).
    G1,
    /// g2 (869.4-869.65 MHz): 10.0 % (1000 bp) — RX2 band.
    G2,
    /// g3 (869.7-870.0 MHz): 1.0 % (100 bp).
    G3,
    /// g4 (865.0-868.0 MHz): 1.0 % (100 bp).
    G4,
}

impl Eu868SubBand {
    /// Returns the sub-band containing `freq_hz`, if any.
    pub const fn for_freq(freq_hz: u32) -> Option<Self> {
        match freq_hz {
            865_000_000..=867_999_999 => Some(Self::G4),
            868_000_000..=868_600_000 => Some(Self::G),
            868_700_000..=869_200_000 => Some(Self::G1),
            869_400_000..=869_650_000 => Some(Self::G2),
            869_700_000..=870_000_000 => Some(Self::G3),
            _ => None,
        }
    }

    /// Duty-cycle ceiling in basis points (`10` = 0.1%, `100` = 1%, `1000` = 10%).
    pub const fn max_duty_bp(self) -> u16 {
        match self {
            // Note: RP002 / ETSI assigns 0.1% to g2 (868.7-869.2), 10% to g3 (869.4-869.65),
            // 1% to g/g1/g4. Keep the exact frequency-to-limit mapping:
            Self::G | Self::G3 | Self::G4 => 100,
            Self::G1 => 10,
            Self::G2 => 1_000,
        }
    }

    /// Index into `RegionState`'s rolling duty tracker array.
    pub const fn index(self) -> usize {
        match self {
            Self::G => 0,
            Self::G1 => 1,
            Self::G2 => 2,
            Self::G3 => 3,
            Self::G4 => 4,
        }
    }
}

/// RX1 or RX2 window tuning parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RxParams {
    /// Carrier frequency in hertz.
    pub freq_hz: u32,
    /// LoRaWAN data rate index.
    pub dr: u8,
}

#[derive(Debug, Clone, Copy, Default)]
struct BandSlot {
    start_ms: u32,
    airtime_ms: u32,
    active: bool,
}

const BAND_WINDOW_MS: u32 = 3_600_000;
const BAND_SLOTS: usize = 16;

/// Mutable channel list and sub-band duty-cycle tracker for a region.
#[derive(Debug, Clone)]
pub struct RegionState {
    /// Region plan.
    pub plan: RegionPlan,
    /// EU868 extra channels `3..=7` configured by CFList/NewChannelReq (0 = disabled).
    pub eu_extra_hz: [u32; 5],
    /// 72-bit channel mask for AU915/US915 (channels `0..72`).
    pub ch_mask: [u16; 5],
    /// `RX1DROffset` (`0..=7`).
    pub rx1_dr_offset: u8,
    /// `RX2DataRate`.
    pub rx2_dr: u8,
    /// `RX2Frequency` in hertz.
    pub rx2_freq_hz: u32,
    /// Global `DutyCycleReq` `MaxDCycle` (`0` = unlimited, else `1 / 2^max_dcycle`).
    pub max_dcycle: u8,
    band_events: [[BandSlot; BAND_SLOTS]; 5],
}

impl RegionState {
    /// Creates default RP002-1.0.4 state for `plan`.
    pub const fn new(plan: RegionPlan) -> Self {
        let (rx2_freq_hz, rx2_dr) = match plan {
            RegionPlan::Eu868 => (869_525_000, 0),
            RegionPlan::Au915 | RegionPlan::Us915 => (923_300_000, 8),
        };
        let ch_mask = match plan {
            RegionPlan::Eu868 => [0x0007, 0, 0, 0, 0],
            // Default all 72 channels enabled; call `enable_fsb2()` for FSB2.
            RegionPlan::Au915 | RegionPlan::Us915 => [0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x00FF],
        };
        Self {
            plan,
            eu_extra_hz: [0; 5],
            ch_mask,
            rx1_dr_offset: 0,
            rx2_dr,
            rx2_freq_hz,
            max_dcycle: 0,
            band_events: [[BandSlot {
                start_ms: 0,
                airtime_ms: 0,
                active: false,
            }; BAND_SLOTS]; 5],
        }
    }

    /// Enables Sub-Band 2 (FSB2: 125 kHz channels `8..=15` plus 500 kHz channel `65`).
    pub fn enable_fsb2(&mut self) {
        if matches!(self.plan, RegionPlan::Au915 | RegionPlan::Us915) {
            self.ch_mask = [0xFF00, 0, 0, 0, 0x0002];
        }
    }

    /// Returns the uplink carrier frequency for channel `ch`.
    pub fn uplink_freq_hz(&self, ch: u8) -> Result<u32, LorawanError> {
        match self.plan {
            RegionPlan::Eu868 => match ch {
                0 => Ok(868_100_000),
                1 => Ok(868_300_000),
                2 => Ok(868_500_000),
                3..=7 => {
                    let f = self.eu_extra_hz[usize::from(ch - 3)];
                    if f == 0 {
                        Err(LorawanError::InvalidChannel)
                    } else {
                        Ok(f)
                    }
                }
                _ => Err(LorawanError::InvalidChannel),
            },
            RegionPlan::Au915 => match ch {
                0..=63 => Ok(915_200_000 + u32::from(ch) * 200_000),
                64..=71 => Ok(915_900_000 + u32::from(ch - 64) * 1_600_000),
                _ => Err(LorawanError::InvalidChannel),
            },
            RegionPlan::Us915 => match ch {
                0..=63 => Ok(902_300_000 + u32::from(ch) * 200_000),
                64..=71 => Ok(903_000_000 + u32::from(ch - 64) * 1_600_000),
                _ => Err(LorawanError::InvalidChannel),
            },
        }
    }

    /// Computes RX1 frequency and data rate following an uplink on `(ul_ch, ul_dr)`.
    pub fn rx1_params(&self, ul_ch: u8, ul_dr: u8) -> Result<RxParams, LorawanError> {
        match self.plan {
            RegionPlan::Eu868 => Ok(RxParams {
                freq_hz: self.uplink_freq_hz(ul_ch)?,
                dr: ul_dr.saturating_sub(self.rx1_dr_offset),
            }),
            RegionPlan::Au915 => {
                if ul_ch > 71 {
                    return Err(LorawanError::InvalidChannel);
                }
                let dl_ch = ul_ch % 8;
                let base_dr: u8 = match ul_dr {
                    0 => 8,
                    1 => 9,
                    2 => 10,
                    3 => 11,
                    4 => 12,
                    5 | 6 => 13,
                    _ => return Err(LorawanError::InvalidArg),
                };
                Ok(RxParams {
                    freq_hz: 923_300_000 + u32::from(dl_ch) * 600_000,
                    dr: base_dr.saturating_sub(self.rx1_dr_offset).max(8),
                })
            }
            RegionPlan::Us915 => {
                if ul_ch > 71 {
                    return Err(LorawanError::InvalidChannel);
                }
                let dl_ch = ul_ch % 8;
                let base_dr: u8 = match ul_dr {
                    0 => 10,
                    1 => 11,
                    2 => 12,
                    3 | 4 => 13,
                    _ => return Err(LorawanError::InvalidArg),
                };
                Ok(RxParams {
                    freq_hz: 923_300_000 + u32::from(dl_ch) * 600_000,
                    dr: base_dr.saturating_sub(self.rx1_dr_offset).max(8),
                })
            }
        }
    }

    /// Returns the RX2 window parameters.
    pub const fn rx2_params(&self) -> RxParams {
        RxParams {
            freq_hz: self.rx2_freq_hz,
            dr: self.rx2_dr,
        }
    }

    /// Applies an optional 16-byte `CFList` from a JoinAccept.
    pub fn apply_cflist(&mut self, cflist: &[u8; 16]) -> Result<(), LorawanError> {
        let cf_type = cflist[15];
        match (self.plan, cf_type) {
            (RegionPlan::Eu868, 0) => {
                for i in 0..5 {
                    let raw = u32::from_le_bytes([cflist[i * 3], cflist[i * 3 + 1], cflist[i * 3 + 2], 0]);
                    self.eu_extra_hz[i] = raw.saturating_mul(100);
                }
                Ok(())
            }
            (RegionPlan::Au915 | RegionPlan::Us915, 1) => {
                for i in 0..5 {
                    self.ch_mask[i] = u16::from_le_bytes([cflist[i * 2], cflist[i * 2 + 1]]);
                }
                Ok(())
            }
            _ => Err(LorawanError::InvalidArg),
        }
    }

    /// Checks and records uplink airtime against ETSI sub-band limits (EU868)
    /// and any network-configured `DutyCycleReq`.
    pub fn check_and_record_tx(
        &mut self,
        now_ms: u32,
        ul_ch: u8,
        airtime_ms: u32,
    ) -> Result<(), LorawanError> {
        if airtime_ms == 0 {
            return Err(LorawanError::InvalidArg);
        }
        let freq = self.uplink_freq_hz(ul_ch)?;
        let (band_idx, mut max_bp) = match self.plan {
            RegionPlan::Eu868 => {
                let b = Eu868SubBand::for_freq(freq).ok_or(LorawanError::InvalidChannel)?;
                (b.index(), b.max_duty_bp())
            }
            RegionPlan::Au915 | RegionPlan::Us915 => (0, 10_000),
        };
        if self.max_dcycle > 0 {
            let cap_bp = if self.max_dcycle >= 14 {
                1
            } else {
                (10_000u32 >> self.max_dcycle).max(1) as u16
            };
            max_bp = max_bp.min(cap_bp);
        }
        let budget_ms = u64::from(BAND_WINDOW_MS) * u64::from(max_bp) / 10_000;
        let slots = &mut self.band_events[band_idx];
        for s in slots.iter_mut() {
            if s.active && now_ms.wrapping_sub(s.start_ms) >= BAND_WINDOW_MS {
                s.active = false;
            }
        }
        let used: u64 = slots
            .iter()
            .filter(|s| s.active)
            .map(|s| u64::from(s.airtime_ms))
            .sum();
        let free = slots.iter().position(|s| !s.active);
        if free.is_none() || used + u64::from(airtime_ms) > budget_ms {
            let retry_after_ms = if u64::from(airtime_ms) > budget_ms {
                u32::MAX
            } else {
                slots
                    .iter()
                    .filter(|s| s.active)
                    .map(|s| BAND_WINDOW_MS - now_ms.wrapping_sub(s.start_ms))
                    .min()
                    .unwrap_or(u32::MAX)
            };
            return Err(LorawanError::DutyCycleExceeded { retry_after_ms });
        }
        slots[free.unwrap()] = BandSlot {
            start_ms: now_ms,
            airtime_ms,
            active: true,
        };
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn au915_and_us915_rx1_mapping() {
        let mut au = RegionState::new(RegionPlan::Au915);
        au.enable_fsb2();
        assert_eq!(au.ch_mask[0], 0xFF00);
        assert_eq!(au.uplink_freq_hz(8).unwrap(), 916_800_000);
        let rx1 = au.rx1_params(9, 2).unwrap(); // 9 % 8 == 1
        assert_eq!(rx1.freq_hz, 923_900_000);
        assert_eq!(rx1.dr, 10);

        let us = RegionState::new(RegionPlan::Us915);
        assert_eq!(us.uplink_freq_hz(0).unwrap(), 902_300_000);
        let rx1 = us.rx1_params(15, 3).unwrap(); // 15 % 8 == 7
        assert_eq!(rx1.freq_hz, 927_500_000);
        assert_eq!(rx1.dr, 13);
        assert_eq!(us.rx2_params(), RxParams { freq_hz: 923_300_000, dr: 8 });
    }

    #[test]
    fn eu868_cflist_and_sub_band_duty_limits() {
        let mut eu = RegionState::new(RegionPlan::Eu868);
        // Sub-band g = 1% = 36 s / hour.
        eu.check_and_record_tx(0, 0, 36_000).unwrap();
        assert!(matches!(
            eu.check_and_record_tx(100, 1, 1),
            Err(LorawanError::DutyCycleExceeded { .. })
        ));
        // CFList adds ch3 in g1 (869.0 MHz, 0.1% = 3.6 s) and ch4 in g2 (869.525 MHz, 10% = 360 s).
        let mut cf = [0u8; 16];
        let g1 = 8_690_000u32.to_le_bytes();
        let g2 = 8_695_250u32.to_le_bytes();
        cf[0..3].copy_from_slice(&g1[..3]);
        cf[3..6].copy_from_slice(&g2[..3]);
        eu.apply_cflist(&cf).unwrap();
        eu.check_and_record_tx(0, 3, 3_600).unwrap();
        assert!(matches!(
            eu.check_and_record_tx(10, 3, 1),
            Err(LorawanError::DutyCycleExceeded { .. })
        ));
        eu.check_and_record_tx(0, 4, 100_000).unwrap();
    }
}
