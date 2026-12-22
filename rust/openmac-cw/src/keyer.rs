//! Iambic CW paddle keyer supporting Curtis Mode A and Mode B with configurable
//! speed (`wpm`), weighting (`weight_pct`), and wrap-safe `u32` millisecond timing.

use crate::{CwError, CwResult};

/// Minimum supported keyer speed (words per minute).
pub const MIN_KEYER_WPM: u8 = 5;
/// Maximum supported keyer speed (words per minute).
pub const MAX_KEYER_WPM: u8 = 60;
/// Minimum supported weighting percentage.
pub const MIN_WEIGHT_PCT: u8 = 25;
/// Maximum supported weighting percentage.
pub const MAX_WEIGHT_PCT: u8 = 75;

/// Iambic keying mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IambicMode {
    /// Mode A: stops after the current element ends when both paddles are released.
    ModeA,
    /// Mode B: queues one opposite element if squeezed past mid-element and then released.
    ModeB,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KeyerPhase {
    Idle,
    SendingDit,
    SendingDah,
    SpaceAfterDit,
    SpaceAfterDah,
}

/// Zero-heap iambic Morse keyer.
#[derive(Debug, Clone, Copy)]
pub struct IambicKeyer {
    mode: IambicMode,
    wpm: u8,
    weight_pct: u8,
    phase: KeyerPhase,
    phase_start_ms: u32,
    phase_dur_ms: u32,
    dit_latched: bool,
    dah_latched: bool,
    squeezed_past_mid: bool,
}

impl IambicKeyer {
    /// Construct a new iambic keyer with 50% (1:1:3) default weighting.
    pub fn new(mode: IambicMode, wpm: u8) -> CwResult<Self> {
        if !(MIN_KEYER_WPM..=MAX_KEYER_WPM).contains(&wpm) {
            return Err(CwError::InvalidArg);
        }
        Ok(Self {
            mode,
            wpm,
            weight_pct: 50,
            phase: KeyerPhase::Idle,
            phase_start_ms: 0,
            phase_dur_ms: 0,
            dit_latched: false,
            dah_latched: false,
            squeezed_past_mid: false,
        })
    }

    /// Return the active iambic mode.
    #[inline]
    pub fn mode(&self) -> IambicMode {
        self.mode
    }

    /// Switch between Mode A and Mode B.
    #[inline]
    pub fn set_mode(&mut self, mode: IambicMode) {
        self.mode = mode;
    }

    /// Return the current keyer speed in WPM.
    #[inline]
    pub fn wpm(&self) -> u8 {
        self.wpm
    }

    /// Set the keyer speed in WPM (`5..=60`).
    pub fn set_wpm(&mut self, wpm: u8) -> CwResult<()> {
        if !(MIN_KEYER_WPM..=MAX_KEYER_WPM).contains(&wpm) {
            return Err(CwError::InvalidArg);
        }
        self.wpm = wpm;
        Ok(())
    }

    /// Return the current weighting percentage (`25..=75`, default `50`).
    #[inline]
    pub fn weight_pct(&self) -> u8 {
        self.weight_pct
    }

    /// Set dit/space weighting percentage (`25..=75`).
    ///
    /// Preserves constant word rate: `dit_on + space = 2 * unit` and `dah_on + space = 4 * unit`.
    pub fn set_weight_pct(&mut self, weight_pct: u8) -> CwResult<()> {
        if !(MIN_WEIGHT_PCT..=MAX_WEIGHT_PCT).contains(&weight_pct) {
            return Err(CwError::InvalidArg);
        }
        self.weight_pct = weight_pct;
        Ok(())
    }

    /// Return whether the key output is currently active (key-down).
    #[inline]
    pub fn is_key_down(&self) -> bool {
        matches!(self.phase, KeyerPhase::SendingDit | KeyerPhase::SendingDah)
    }

    /// Reset keyer state and paddle latches.
    pub fn reset(&mut self) {
        self.phase = KeyerPhase::Idle;
        self.phase_start_ms = 0;
        self.phase_dur_ms = 0;
        self.dit_latched = false;
        self.dah_latched = false;
        self.squeezed_past_mid = false;
    }

    #[inline]
    fn dit_ms(&self) -> u32 {
        let unit = 1_200u32 / (self.wpm as u32);
        ((unit * self.weight_pct as u32) / 50).max(1)
    }

    #[inline]
    fn space_ms(&self) -> u32 {
        let unit = 1_200u32 / (self.wpm as u32);
        ((unit * (100 - self.weight_pct as u32)) / 50).max(1)
    }

    #[inline]
    fn dah_ms(&self) -> u32 {
        let unit = 1_200u32 / (self.wpm as u32);
        (2 * unit + self.dit_ms()).max(3)
    }

    /// Advance the keyer state machine using wrap-safe millisecond timestamp `now_ms`.
    ///
    /// Returns `true` when the transmitter key line should be closed (key-down).
    pub fn update(&mut self, now_ms: u32, dit_paddle: bool, dah_paddle: bool) -> bool {
        let elapsed = now_ms.wrapping_sub(self.phase_start_ms);

        // Track opposite-paddle latch memory and Mode B mid-element squeeze detection.
        match self.phase {
            KeyerPhase::SendingDit => {
                if dah_paddle && !dit_paddle {
                    self.dah_latched = true;
                } else if dit_paddle
                    && dah_paddle
                    && self.mode == IambicMode::ModeB
                    && elapsed >= self.phase_dur_ms / 2
                {
                    self.squeezed_past_mid = true;
                    self.dah_latched = true;
                }
            }
            KeyerPhase::SendingDah => {
                if dit_paddle && !dah_paddle {
                    self.dit_latched = true;
                } else if dit_paddle
                    && dah_paddle
                    && self.mode == IambicMode::ModeB
                    && elapsed >= self.phase_dur_ms / 2
                {
                    self.squeezed_past_mid = true;
                    self.dit_latched = true;
                }
            }
            KeyerPhase::SpaceAfterDit => {
                if dah_paddle && !dit_paddle {
                    self.dah_latched = true;
                } else if dit_paddle && !dah_paddle {
                    self.dit_latched = true;
                }
            }
            KeyerPhase::SpaceAfterDah => {
                if dit_paddle && !dah_paddle {
                    self.dit_latched = true;
                } else if dah_paddle && !dit_paddle {
                    self.dah_latched = true;
                }
            }
            KeyerPhase::Idle => {}
        }

        // Advance phase when current timer expires (wrap-safe).
        match self.phase {
            KeyerPhase::Idle => {
                if dit_paddle {
                    self.phase = KeyerPhase::SendingDit;
                    self.phase_start_ms = now_ms;
                    self.phase_dur_ms = self.dit_ms();
                    self.dit_latched = false;
                    self.dah_latched = false;
                    self.squeezed_past_mid = false;
                } else if dah_paddle {
                    self.phase = KeyerPhase::SendingDah;
                    self.phase_start_ms = now_ms;
                    self.phase_dur_ms = self.dah_ms();
                    self.dit_latched = false;
                    self.dah_latched = false;
                    self.squeezed_past_mid = false;
                }
            }
            KeyerPhase::SendingDit => {
                if elapsed >= self.phase_dur_ms {
                    // In Mode A, release stops cleanly after this element; live hold queues opposite.
                    if self.mode == IambicMode::ModeA && !dit_paddle && !dah_paddle {
                        // Preserve single-paddle tap memory only if not released from squeeze.
                    } else if dah_paddle {
                        self.dah_latched = true;
                    }
                    self.phase = KeyerPhase::SpaceAfterDit;
                    self.phase_start_ms = now_ms;
                    self.phase_dur_ms = self.space_ms();
                    self.squeezed_past_mid = false;
                }
            }
            KeyerPhase::SendingDah => {
                if elapsed >= self.phase_dur_ms {
                    if self.mode == IambicMode::ModeA && !dit_paddle && !dah_paddle {
                        // Mode A stops cleanly at element end.
                    } else if dit_paddle {
                        self.dit_latched = true;
                    }
                    self.phase = KeyerPhase::SpaceAfterDah;
                    self.phase_start_ms = now_ms;
                    self.phase_dur_ms = self.space_ms();
                    self.squeezed_past_mid = false;
                }
            }
            KeyerPhase::SpaceAfterDit => {
                if elapsed >= self.phase_dur_ms {
                    let want_dah = self.dah_latched || dah_paddle;
                    let want_dit = self.dit_latched || dit_paddle;
                    self.dit_latched = false;
                    self.dah_latched = false;
                    if want_dah {
                        self.phase = KeyerPhase::SendingDah;
                        self.phase_start_ms = now_ms;
                        self.phase_dur_ms = self.dah_ms();
                    } else if want_dit {
                        self.phase = KeyerPhase::SendingDit;
                        self.phase_start_ms = now_ms;
                        self.phase_dur_ms = self.dit_ms();
                    } else {
                        self.phase = KeyerPhase::Idle;
                        self.phase_dur_ms = 0;
                    }
                }
            }
            KeyerPhase::SpaceAfterDah => {
                if elapsed >= self.phase_dur_ms {
                    let want_dit = self.dit_latched || dit_paddle;
                    let want_dah = self.dah_latched || dah_paddle;
                    self.dit_latched = false;
                    self.dah_latched = false;
                    if want_dit {
                        self.phase = KeyerPhase::SendingDit;
                        self.phase_start_ms = now_ms;
                        self.phase_dur_ms = self.dit_ms();
                    } else if want_dah {
                        self.phase = KeyerPhase::SendingDah;
                        self.phase_start_ms = now_ms;
                        self.phase_dur_ms = self.dah_ms();
                    } else {
                        self.phase = KeyerPhase::Idle;
                        self.phase_dur_ms = 0;
                    }
                }
            }
        }

        self.is_key_down()
    }
}
