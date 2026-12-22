//! Clean-room `#![no_std]` Morse/CW suite (`G-13`).
//!
//! Includes:
//! - ITU-R M.1677-1 character table and prosigns (`<AR>`, `<SK>`, `<BT>`, `<SOS>`)
//! - [`keyer::IambicKeyer`] (Curtis Mode A / Mode B with configurable WPM and weighting)
//! - [`decoder::CwToneDecoder`] (Goertzel + Schmitt hysteresis + bounce/stuck guards + EMA tracker)
//! - [`koch::KochTrainer`] (40-char Koch order, seeded `xorshift64`, Farnsworth timing)
//! - [`beacon::BeaconScheduler`] (callsign + Maidenhead grid formatter + slot timer)
//! - `tx-lab`-gated [`TxPermitToken`] and [`beacon::CwWaveformGen`] (absent in default builds)

#![no_std]
#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

pub mod beacon;
pub mod decoder;
pub mod keyer;
pub mod koch;

pub use beacon::{validate_callsign, validate_maidenhead, BeaconScheduler};
#[cfg(any(test, feature = "tx-lab"))]
pub use beacon::CwWaveformGen;
pub use decoder::{CwToneDecoder, MAX_TONE_HZ, MIN_TONE_HZ};
pub use keyer::{IambicKeyer, IambicMode};
pub use koch::{
    calculate_accuracy_permille, FarnsworthTiming, KochTrainer, Xorshift64, KOCH_ADVANCE_PERMILLE,
    KOCH_ORDER,
};

/// Errors returned by `openmac-cw` operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CwError {
    /// Invalid speed, frequency, weighting, or timing parameter.
    InvalidArg,
    /// Caller-supplied buffer was too small for the formatted output.
    BufferTooSmall,
    /// Input character or pattern is not present in the ITU-R M.1677-1 table.
    UnknownSymbol,
    /// Callsign failed basic ASCII alphanumeric/`/` validation.
    InvalidCallsign,
    /// Maidenhead grid locator failed 4- or 6-character validation.
    InvalidGrid,
    /// Transmit waveform generation requires `feature = "tx-lab"` and a [`TxPermitToken`].
    TxForbidden,
}

/// Convenience result alias for `openmac-cw`.
pub type CwResult<T> = Result<T, CwError>;

/// Supported ITU-R M.1677-1 procedural signals (prosigns).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Prosign {
    /// End of message (`.-.-.`).
    Ar,
    /// End of contact / silent key (`...-.-`).
    Sk,
    /// Break / pause (`-...-`).
    Bt,
    /// International distress signal (`...---...`).
    Sos,
}

impl Prosign {
    /// Return the Morse dot/dash pattern for this prosign.
    #[inline]
    pub const fn pattern(self) -> &'static str {
        match self {
            Self::Ar => ".-.-.",
            Self::Sk => "...-.-",
            Self::Bt => "-...-",
            Self::Sos => "...---...",
        }
    }

    /// Return the bracketed textual label for this prosign.
    #[inline]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Ar => "<AR>",
            Self::Sk => "<SK>",
            Self::Bt => "<BT>",
            Self::Sos => "<SOS>",
        }
    }
}

/// Non-forgeable capability token gating lab/loopback CW waveform generation.
///
/// Absent entirely when `feature = "tx-lab"` is disabled (except during unit tests).
#[cfg(any(test, feature = "tx-lab"))]
#[derive(Debug)]
pub struct TxPermitToken {
    _priv: (),
}

#[cfg(any(test, feature = "tx-lab"))]
impl TxPermitToken {
    /// Issue a permit token strictly for host loopback or lab-bench TX testing.
    #[inline]
    pub const fn new_lab_loopback() -> Self {
        Self { _priv: () }
    }
}

/// ITU-R M.1677-1 character-to-pattern lookup table.
pub const ITU_TABLE: &[(u8, &str)] = &[
    (b'A', ".-"),
    (b'B', "-..."),
    (b'C', "-.-."),
    (b'D', "-.."),
    (b'E', "."),
    (b'F', "..-."),
    (b'G', "--."),
    (b'H', "...."),
    (b'I', ".."),
    (b'J', ".---"),
    (b'K', "-.-"),
    (b'L', ".-.."),
    (b'M', "--"),
    (b'N', "-."),
    (b'O', "---"),
    (b'P', ".--."),
    (b'Q', "--.-"),
    (b'R', ".-."),
    (b'S', "..."),
    (b'T', "-"),
    (b'U', "..-"),
    (b'V', "...-"),
    (b'W', ".--"),
    (b'X', "-..-"),
    (b'Y', "-.--"),
    (b'Z', "--.."),
    (b'0', "-----"),
    (b'1', ".----"),
    (b'2', "..---"),
    (b'3', "...--"),
    (b'4', "....-"),
    (b'5', "....."),
    (b'6', "-...."),
    (b'7', "--..."),
    (b'8', "---.."),
    (b'9', "----."),
    (b'.', ".-.-.-"),
    (b',', "--..--"),
    (b'?', "..--.."),
    (b'\'', ".----."),
    (b'!', "-.-.--"),
    (b'/', "-..-."),
    (b'(', "-.--."),
    (b')', "-.--.-"),
    (b'&', ".-..."),
    (b':', "---..."),
    (b';', "-.-.-."),
    (b'=', "-...-"),
    (b'+', ".-.-."),
    (b'-', "-....-"),
    (b'_', "..--.-"),
    (b'"', ".-..-."),
    (b'$', "...-..-"),
    (b'@', ".--.-."),
];

/// Compute the nominal dit duration in milliseconds for `wpm` (PARIS standard = 1200 / wpm).
#[inline]
pub const fn dit_duration_ms(wpm: u8) -> u32 {
    if wpm == 0 {
        1_200
    } else {
        1_200 / (wpm as u32)
    }
}

/// Look up the ITU-R M.1677-1 dot/dash pattern for an ASCII character (case-insensitive).
pub fn encode_char(ch: u8) -> Option<&'static str> {
    let up = ch.to_ascii_uppercase();
    for &(sym, pat) in ITU_TABLE {
        if sym == up {
            return Some(pat);
        }
    }
    None
}

/// Look up the uppercase ASCII character matching a dot/dash pattern.
pub fn decode_pattern(pattern: &str) -> Option<u8> {
    for &(sym, pat) in ITU_TABLE {
        if pat == pattern {
            return Some(sym);
        }
    }
    None
}

/// Look up a prosign matching a dot/dash pattern (`<AR>`, `<SK>`, `<BT>`, `<SOS>`).
pub fn decode_prosign(pattern: &str) -> Option<Prosign> {
    match pattern {
        ".-.-." => Some(Prosign::Ar),
        "...-.-" => Some(Prosign::Sk),
        "-...-" => Some(Prosign::Bt),
        "...---..." => Some(Prosign::Sos),
        _ => None,
    }
}

/// Encode ASCII text (including inline `<AR>`, `<SK>`, `<BT>`, `<SOS>` prosigns) into
/// space-separated dot/dash patterns written to `out`.
pub fn encode_text(text: &str, out: &mut [u8]) -> CwResult<usize> {
    let bytes = text.as_bytes();
    let mut i = 0usize;
    let mut pos = 0usize;
    let mut need_sep = false;

    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            if need_sep {
                if pos >= out.len() {
                    return Err(CwError::BufferTooSmall);
                }
                out[pos] = b'/';
                pos += 1;
                need_sep = false;
            }
            i += 1;
            continue;
        }

        let pat = if b == b'<' {
            let rest = &text[i..];
            if rest.len() >= 4 && rest[..4].eq_ignore_ascii_case("<AR>") {
                i += 4;
                Prosign::Ar.pattern()
            } else if rest.len() >= 4 && rest[..4].eq_ignore_ascii_case("<SK>") {
                i += 4;
                Prosign::Sk.pattern()
            } else if rest.len() >= 4 && rest[..4].eq_ignore_ascii_case("<BT>") {
                i += 4;
                Prosign::Bt.pattern()
            } else if rest.len() >= 5 && rest[..5].eq_ignore_ascii_case("<SOS>") {
                i += 5;
                Prosign::Sos.pattern()
            } else {
                return Err(CwError::UnknownSymbol);
            }
        } else {
            i += 1;
            encode_char(b).ok_or(CwError::UnknownSymbol)?
        };

        let pb = pat.as_bytes();
        let extra = if need_sep { 1 } else { 0 };
        if pos + extra + pb.len() > out.len() {
            return Err(CwError::BufferTooSmall);
        }
        if need_sep {
            out[pos] = b' ';
            pos += 1;
        }
        out[pos..pos + pb.len()].copy_from_slice(pb);
        pos += pb.len();
        need_sep = true;
    }

    Ok(pos)
}

/// Convenience `alloc` wrapper returning encoded Morse text as a `String`.
#[cfg(feature = "alloc")]
pub fn encode_text_string(text: &str) -> CwResult<alloc::string::String> {
    let mut buf = alloc::vec![0u8; text.len().saturating_mul(8).max(16)];
    let n = encode_text(text, &mut buf)?;
    buf.truncate(n);
    alloc::string::String::from_utf8(buf).map_err(|_| CwError::UnknownSymbol)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec;
    use std::vec::Vec;

    #[test]
    fn itu_table_and_prosigns_roundtrip() {
        for &(ch, pat) in ITU_TABLE {
            assert_eq!(encode_char(ch), Some(pat));
            if ch.is_ascii_uppercase() {
                assert_eq!(encode_char(ch.to_ascii_lowercase()), Some(pat));
            }
            assert!(decode_pattern(pat).is_some());
        }
        assert_eq!(decode_prosign(".-.-."), Some(Prosign::Ar));
        assert_eq!(decode_prosign("...-.-"), Some(Prosign::Sk));
        assert_eq!(decode_prosign("-...-"), Some(Prosign::Bt));
        assert_eq!(decode_prosign("...---..."), Some(Prosign::Sos));

        let mut buf = [0u8; 64];
        let n = encode_text("CQ <AR>", &mut buf).unwrap();
        assert_eq!(&buf[..n], b"-.-. --.-/.-.-.");
    }

    #[test]
    fn iambic_mode_a_vs_mode_b_mid_element_squeeze() {
        // 20 WPM -> dit = 60 ms, space = 60 ms, dah = 180 ms.
        let mut a = IambicKeyer::new(IambicMode::ModeA, 20).unwrap();
        let mut b = IambicKeyer::new(IambicMode::ModeB, 20).unwrap();

        let mut a_marks = 0u32;
        let mut b_marks = 0u32;
        let mut a_prev = false;
        let mut b_prev = false;

        // Squeeze both paddles from t=0..=35 ms (past mid-element of 60 ms dit), then release both.
        for t in 0..400u32 {
            let squeeze = t <= 35;
            let ka = a.update(t, squeeze, squeeze);
            let kb = b.update(t, squeeze, squeeze);
            if ka && !a_prev {
                a_marks += 1;
            }
            if kb && !b_prev {
                b_marks += 1;
            }
            a_prev = ka;
            b_prev = kb;
        }
        assert_eq!(a_marks, 1, "Mode A must stop after the current element");
        assert_eq!(b_marks, 2, "Mode B must queue one opposite element on mid-element release");
    }

    #[test]
    fn iambic_keyer_handles_u32_wrap() {
        let mut k = IambicKeyer::new(IambicMode::ModeB, 20).unwrap();
        let start = u32::MAX - 20;
        let mut transitions = 0u32;
        let mut prev = false;
        for step in 0..300u32 {
            let now = start.wrapping_add(step);
            let down = k.update(now, step < 5, false);
            if down != prev {
                transitions += 1;
                prev = down;
            }
        }
        assert_eq!(transitions, 2, "expected single clean dit across u32 wrap");
    }

    #[test]
    fn decoder_handles_bounce_stuck_carrier_wrap_and_2x_wpm_jump() {
        let mut dec = CwToneDecoder::new(8_000, 700.0).unwrap();
        dec.set_estimated_wpm(12).unwrap();
        let mut out = [0u8; 32];
        let mut written = 0usize;

        // Helper to push a key-down / key-up interval cleanly across u32 wrap,
        // holding each transition for `min_pulse_ms` (5 ms) when `dur >= 5`.
        let mut now = u32::MAX - 100;
        let mut step = |dec: &mut CwToneDecoder, dur: u32, down: bool, out: &mut [u8], w: &mut usize| {
            *w += dec.push_key_state(now, down, &mut out[*w..]);
            if dur >= 5 {
                *w += dec.push_key_state(now.wrapping_add(5), down, &mut out[*w..]);
            }
            now = now.wrapping_add(dur);
        };

        // 1. Key bounce (<5 ms) must be ignored.
        step(&mut dec, 2, true, &mut out, &mut written);
        step(&mut dec, 2, false, &mut out, &mut written);
        assert_eq!(written, 0);

        // 2. Stuck carrier (>2000 ms) flags stuck state while held and recovers cleanly on release.
        step(&mut dec, 2_500, true, &mut out, &mut written);
        step(&mut dec, 0, true, &mut out, &mut written);
        assert!(dec.is_stuck_carrier());
        step(&mut dec, 500, false, &mut out, &mut written);
        assert!(!dec.is_stuck_carrier());

        // 3. Send "A" (.-) at 12 WPM (dit=100 ms), then jump 2x to 24 WPM (dit=50 ms) sending "E I".
        dec.set_estimated_wpm(12).unwrap();
        let mut send_morse = |dec: &mut CwToneDecoder, dit: u32, text: &str, out: &mut [u8], w: &mut usize| {
            for ch in text.bytes() {
                if ch == b' ' {
                    *w += dec.push_key_state(now, false, &mut out[*w..]);
                    now = now.wrapping_add(dit * 4);
                    continue;
                }
                let pat = encode_char(ch).unwrap();
                for (idx, p) in pat.bytes().enumerate() {
                    let mark = if p == b'-' { dit * 3 } else { dit };
                    *w += dec.push_key_state(now, true, &mut out[*w..]);
                    *w += dec.push_key_state(now.wrapping_add(5), true, &mut out[*w..]);
                    now = now.wrapping_add(mark);
                    *w += dec.push_key_state(now, false, &mut out[*w..]);
                    *w += dec.push_key_state(now.wrapping_add(5), false, &mut out[*w..]);
                    now = now.wrapping_add(if idx + 1 < pat.len() { dit } else { dit * 3 });
                }
            }
            *w += dec.push_key_state(now, false, &mut out[*w..]);
        };

        send_morse(&mut dec, 100, "A", &mut out, &mut written);
        // Adapt rapidly with a few dits/dahs at 24 WPM (2x faster).
        send_morse(&mut dec, 50, "EEEE AI", &mut out, &mut written);
        assert!(
            dec.estimated_wpm() >= 18,
            "expected EMA tracker to adapt toward 24 WPM, got {}",
            dec.estimated_wpm()
        );
        let decoded = core::str::from_utf8(&out[..written]).unwrap();
        assert!(decoded.starts_with('A'), "expected leading 'A', got '{decoded}'");
    }

    #[test]
    fn decoder_ignores_4ms_dropout_inside_dah() {
        let mut dec = CwToneDecoder::new(8_000, 700.0).unwrap();
        dec.set_estimated_wpm(20).unwrap(); // dit = 60 ms, dah = 180 ms
        dec.set_min_pulse_ms(5);
        let mut out = [0u8; 16];
        let mut written = 0usize;

        // 180 ms dah with a 4 ms dropout from t = 90..94 ms, polled every 1 ms, followed by silence.
        for t in 0..400u32 {
            let key_down = (t < 90) || (94..180).contains(&t);
            written += dec.push_key_state(t, key_down, &mut out[written..]);
        }
        assert_eq!(&out[..written], b"T", "4 ms dropout must not split dah");
    }

    #[test]
    fn decoder_goertzel_audio_path() {
        let fs = 8_000.0;
        let mut dec = CwToneDecoder::new(8_000, 700.0).unwrap();
        dec.set_estimated_wpm(20).unwrap();
        let dit_samples = (fs * 0.060) as usize; // 60 ms dit
        let mut pcm = Vec::new();
        let mut push_tone = |samples: usize, on: bool| {
            for i in 0..samples {
                if on {
                    let phase = core::f32::consts::TAU * 700.0 * (i as f32) / fs;
                    pcm.push((phase.sin() * 20_000.0) as i16);
                } else {
                    pcm.push(0);
                }
            }
        };
        // Send 'K' (-.-)
        push_tone(dit_samples * 3, true);
        push_tone(dit_samples, false);
        push_tone(dit_samples, true);
        push_tone(dit_samples, false);
        push_tone(dit_samples * 3, true);
        push_tone(dit_samples * 4, false);

        let mut out = [0u8; 16];
        let n = dec.push_samples(&pcm, &mut out);
        assert!(n >= 1 && out[0] == b'K', "expected 'K', got {:?}", &out[..n]);
    }

    #[test]
    fn koch_trainer_order_groups_and_advance() {
        assert_eq!(KOCH_ORDER.len(), 40);
        assert_eq!(&KOCH_ORDER[..4], b"KMRS");
        let mut tr = KochTrainer::new(20, 12, 0x1234_5678).unwrap();
        assert_eq!(tr.active_chars(), b"KM");

        let timing = tr.farnsworth_timing_ms();
        assert!((timing.dit_ms - 60.0).abs() < 0.01);
        assert!(timing.char_space_ms > timing.dah_ms);

        let mut buf = [0u8; 32];
        let n = tr.generate_groups(3, &mut buf).unwrap();
        assert_eq!(n, 17);
        assert!(buf[..n].iter().all(|&c| c == b'K' || c == b'M' || c == b' '));

        assert_eq!(tr.score_attempt(b"KMKMK", b"KMMMK"), 800);
        assert_eq!(tr.level(), 2);
        assert_eq!(tr.score_attempt(b"KM KMK", b"kM kmk"), 1000);
        assert_eq!(tr.level(), 3);
        assert_eq!(tr.active_chars(), b"KMR");
    }

    #[test]
    fn beacon_scheduler_and_tx_lab_waveform_gen() {
        let mut sched = BeaconScheduler::new("vk4abc", "qg62", 20, 15_000).unwrap();
        let mut msg = [0u8; 32];
        let n = sched.format_message(&mut msg).unwrap();
        assert_eq!(&msg[..n], b"DE VK4ABC QG62");

        assert!(validate_maidenhead("QG62lh").is_ok());
        assert!(validate_maidenhead("ZZ99").is_err());

        // Start transmission at t = 0 and verify it finishes well before 15 s slot.
        let mut saw_on = false;
        for t in (0..12_000u32).step_by(10) {
            if sched.next_key_state(t) {
                saw_on = true;
            }
        }
        assert!(saw_on);
        assert!(!sched.is_transmitting());

        // Verify TxPermitToken-gated raised-cosine waveform ramp.
        let token = TxPermitToken::new_lab_loopback();
        let mut wf = CwWaveformGen::new(&token, 8_000, 700.0, 5.0, 16_000).unwrap();
        let mut samples = vec![0i16; 160];
        wf.render_i16(&token, true, &mut samples);
        assert!(wf.envelope() > 0.99);
        assert!(samples[0].abs() < 200, "raised cosine must start smoothly near zero");
        wf.render_i16(&token, false, &mut samples);
        assert!(wf.envelope() < 0.01);
    }
}
