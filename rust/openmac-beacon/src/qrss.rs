//! Slow CW (QRSS) and dual-frequency CW (DFCW) symbol scheduler.

use crate::BeaconError;

/// Keying mode for QRSS beacons.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QrssMode {
    /// On-off keying where dot = 1 unit, dash = 3 units, inter-element = 1 unit.
    SlowCw,
    /// Dual-frequency CW: dot emits `Low` for 1 unit, dash emits `High` for 1 unit.
    Dfcw,
}

/// Output state of a single scheduled QRSS event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QrssTone {
    /// Carrier off (inter-element/character/word space).
    Off,
    /// Carrier on (Slow CW mark).
    Mark,
    /// Lower frequency tone (DFCW dot).
    Low,
    /// Upper frequency tone (DFCW dash).
    High,
}

/// One timed symbol element in a QRSS schedule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QrssEvent {
    pub tone: QrssTone,
    pub duration_ms: u32,
}

fn morse_pattern(ch: u8) -> Option<&'static [u8]> {
    let c = if ch.is_ascii_lowercase() { ch - 32 } else { ch };
    let pat: &'static [u8] = match c {
        b'A' => b".-",
        b'B' => b"-...",
        b'C' => b"-.-.",
        b'D' => b"-..",
        b'E' => b".",
        b'F' => b"..-.",
        b'G' => b"--.",
        b'H' => b"....",
        b'I' => b"..",
        b'J' => b".---",
        b'K' => b"-.-",
        b'L' => b".-..",
        b'M' => b"--",
        b'N' => b"-.",
        b'O' => b"---",
        b'P' => b".--.",
        b'Q' => b"--.-",
        b'R' => b".-.",
        b'S' => b"...",
        b'T' => b"-",
        b'U' => b"..-",
        b'V' => b"...-",
        b'W' => b".--",
        b'X' => b"-..-",
        b'Y' => b"-.--",
        b'Z' => b"--..",
        b'0' => b"-----",
        b'1' => b".----",
        b'2' => b"..---",
        b'3' => b"...--",
        b'4' => b"....-",
        b'5' => b".....",
        b'6' => b"-....",
        b'7' => b"--...",
        b'8' => b"---..",
        b'9' => b"----.",
        b'/' => b"-..-.",
        _ => return None,
    };
    Some(pat)
}

/// Validate that beacon text is non-empty and contains only supported Morse characters and spaces.
pub fn validate_beacon_text(text: &[u8]) -> Result<(), BeaconError> {
    if text.is_empty() {
        return Err(BeaconError::InvalidText);
    }
    let mut has_symbol = false;
    for &b in text {
        if b == b' ' {
            continue;
        }
        if morse_pattern(b).is_none() {
            return Err(BeaconError::InvalidText);
        }
        has_symbol = true;
    }
    if !has_symbol {
        return Err(BeaconError::InvalidText);
    }
    Ok(())
}

/// Schedule a QRSS/DFCW message into `out`, returning the number of events written.
pub fn schedule_qrss(
    text: &[u8],
    mode: QrssMode,
    dot_ms: u32,
    out: &mut [QrssEvent],
) -> Result<usize, BeaconError> {
    validate_beacon_text(text)?;
    if dot_ms == 0 {
        return Err(BeaconError::InvalidTiming);
    }
    let dash_ms = dot_ms.checked_mul(3).ok_or(BeaconError::InvalidTiming)?;
    let word_gap_ms = dot_ms.checked_mul(7).ok_or(BeaconError::InvalidTiming)?;

    let mut pos = 0usize;
    let mut push = |tone: QrssTone, duration_ms: u32| -> Result<(), BeaconError> {
        if pos >= out.len() {
            return Err(BeaconError::BufferTooSmall);
        }
        out[pos] = QrssEvent { tone, duration_ms };
        pos += 1;
        Ok(())
    };

    let mut need_char_gap = false;
    let mut need_word_gap = false;
    for &b in text {
        if b == b' ' {
            if need_char_gap {
                need_word_gap = true;
                need_char_gap = false;
            }
            continue;
        }
        let pat = morse_pattern(b).ok_or(BeaconError::InvalidText)?;
        if need_word_gap {
            push(QrssTone::Off, word_gap_ms)?;
            need_word_gap = false;
        } else if need_char_gap {
            push(QrssTone::Off, dash_ms)?;
        }
        for (idx, &sym) in pat.iter().enumerate() {
            if idx > 0 {
                push(QrssTone::Off, dot_ms)?;
            }
            match (mode, sym) {
                (QrssMode::SlowCw, b'.') => push(QrssTone::Mark, dot_ms)?,
                (QrssMode::SlowCw, b'-') => push(QrssTone::Mark, dash_ms)?,
                (QrssMode::Dfcw, b'.') => push(QrssTone::Low, dot_ms)?,
                (QrssMode::Dfcw, b'-') => push(QrssTone::High, dot_ms)?,
                _ => return Err(BeaconError::InvalidText),
            }
        }
        need_char_gap = true;
    }
    Ok(pos)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slow_cw_sos_timing() {
        let mut buf = [QrssEvent {
            tone: QrssTone::Off,
            duration_ms: 0,
        }; 64];
        let n = schedule_qrss(b"E T", QrssMode::SlowCw, 3_000, &mut buf).unwrap();
        assert_eq!(n, 3);
        assert_eq!(
            &buf[..n],
            &[
                QrssEvent {
                    tone: QrssTone::Mark,
                    duration_ms: 3_000
                },
                QrssEvent {
                    tone: QrssTone::Off,
                    duration_ms: 21_000
                },
                QrssEvent {
                    tone: QrssTone::Mark,
                    duration_ms: 9_000
                },
            ]
        );
    }

    #[test]
    fn dfcw_maps_dots_low_dashes_high() {
        let mut buf = [QrssEvent {
            tone: QrssTone::Off,
            duration_ms: 0,
        }; 32];
        let n = schedule_qrss(b"VK4", QrssMode::Dfcw, 10_000, &mut buf).unwrap();
        assert!(n > 0);
        assert!(buf[..n].iter().any(|e| e.tone == QrssTone::Low));
        assert!(buf[..n].iter().any(|e| e.tone == QrssTone::High));
        assert!(buf[..n].iter().all(|e| e.duration_ms <= 30_000));
    }

    #[test]
    fn rejects_invalid_inputs_and_small_buffer() {
        let mut buf = [QrssEvent {
            tone: QrssTone::Off,
            duration_ms: 0,
        }; 2];
        assert_eq!(
            schedule_qrss(b"", QrssMode::SlowCw, 1_000, &mut buf),
            Err(BeaconError::InvalidText)
        );
        assert_eq!(
            schedule_qrss(b"   ", QrssMode::SlowCw, 1_000, &mut buf),
            Err(BeaconError::InvalidText)
        );
        assert_eq!(
            schedule_qrss(b"VK4!", QrssMode::SlowCw, 1_000, &mut buf),
            Err(BeaconError::InvalidText)
        );
        assert_eq!(
            schedule_qrss(b"E", QrssMode::SlowCw, 0, &mut buf),
            Err(BeaconError::InvalidTiming)
        );
        assert_eq!(
            schedule_qrss(b"E", QrssMode::SlowCw, u32::MAX, &mut buf),
            Err(BeaconError::InvalidTiming)
        );
        assert_eq!(
            schedule_qrss(b"VK4JUP", QrssMode::SlowCw, 1_000, &mut buf),
            Err(BeaconError::BufferTooSmall)
        );
    }
}
