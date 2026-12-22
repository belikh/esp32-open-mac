//! Dispatch a capture to every decoder.

use crate::klimalogg::KlimaLoggDecoder;
use crate::neptune_r900::NeptuneR900Decoder;
use crate::oregon_osv3::OregonOsv3Decoder;
use crate::wh65b::Wh65bDecoder;
use crate::{
    PacketDecoder, PacketFrame, PulseDecoder, PulseTrain, SensorError, SensorReading,
};

/// Registry of every built-in decoder.
#[derive(Debug, Clone, Copy, Default)]
pub struct SensorRegistry {
    wh65b: Wh65bDecoder,
    klimalogg: KlimaLoggDecoder,
    oregon: OregonOsv3Decoder,
    neptune: NeptuneR900Decoder,
}

fn specificity(e: SensorError) -> u8 {
    match e {
        SensorError::BadLength | SensorError::BadSignature | SensorError::NoMatch => 0,
        SensorError::Truncated | SensorError::ManchesterError => 1,
        _ => 2,
    }
}

fn pick<'a>(
    results: impl Iterator<Item = Result<SensorReading, SensorError>> + 'a,
) -> Result<SensorReading, SensorError> {
    let mut found: Option<SensorReading> = None;
    let mut best = SensorError::NoMatch;
    for r in results {
        match r {
            Ok(v) => {
                if found.is_some() {
                    return Err(SensorError::Ambiguous);
                }
                found = Some(v);
            }
            Err(e) => {
                if specificity(e) > specificity(best) {
                    best = e;
                }
            }
        }
    }
    found.ok_or(best)
}

impl SensorRegistry {
    /// A registry with all decoders.
    pub const fn new() -> Self {
        Self {
            wh65b: Wh65bDecoder,
            klimalogg: KlimaLoggDecoder,
            oregon: OregonOsv3Decoder,
            neptune: NeptuneR900Decoder,
        }
    }

    /// Decode a packet with whichever decoder accepts it. A capture
    /// accepted by more than one decoder yields [`SensorError::Ambiguous`];
    /// if none accepts it the most specific failure is returned.
    pub fn decode_packet(&self, frame: &dyn PacketFrame) -> Result<SensorReading, SensorError> {
        let decoders: [&dyn PacketDecoder; 4] =
            [&self.wh65b, &self.klimalogg, &self.oregon, &self.neptune];
        pick(decoders.into_iter().map(|d| d.decode_packet(frame)))
    }

    /// Decode an OOK pulse capture.
    pub fn decode_pulses(&self, train: &dyn PulseTrain) -> Result<SensorReading, SensorError> {
        let decoders: [&dyn PulseDecoder; 2] = [&self.oregon, &self.neptune];
        pick(decoders.into_iter().map(|d| d.decode_pulses(train)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Model, RawFrame, SpanSlice};
    use std::vec::Vec;

    #[test]
    fn dispatches_all_four_packet_decoders() {
        let reg = SensorRegistry::new();

        let wh = crate::wh65b::tests::build(225, 50, 180, false);
        assert_eq!(reg.decode_packet(&RawFrame::new(&wh)).unwrap().model, Model::FineOffsetWh65b);

        let kl = crate::klimalogg::tests::build(0x1234, -5, 45, true, 2);
        assert_eq!(reg.decode_packet(&RawFrame::new(&kl)).unwrap().model, Model::TfaKlimaLoggPro);

        let os = crate::oregon_osv3::tests::build_temp_hum(
            crate::oregon_osv3::ID_THGR810,
            1,
            0x22,
            195,
            55,
            false,
        );
        assert_eq!(reg.decode_packet(&RawFrame::new(&os)).unwrap().model, Model::OregonOsv3);

        let r9 = crate::neptune_r900::tests::build(999, 0, 1, 42);
        assert_eq!(reg.decode_packet(&RawFrame::new(&r9)).unwrap().model, Model::NeptuneR900);
    }

    #[test]
    fn dispatches_both_pulse_decoders() {
        let reg = SensorRegistry::new();

        let os = crate::oregon_osv3::tests::build_temp_only(1, 0x11, 200, false);
        let nibs: Vec<u8> = os.iter().flat_map(|&b| [b >> 4, b & 0xF]).collect();
        let os_pulses = crate::oregon_osv3::tests::encode_pulses(&nibs, false, None);
        assert_eq!(reg.decode_pulses(&SpanSlice(&os_pulses)).unwrap().model, Model::OregonOsv3);

        let r9 = crate::neptune_r900::tests::build(42, 0x01, 0, 1234);
        let r9_pulses = crate::neptune_r900::tests::encode_pulses(&r9, false, None);
        assert_eq!(reg.decode_pulses(&SpanSlice(&r9_pulses)).unwrap().model, Model::NeptuneR900);
    }

    #[test]
    fn rejects_unknown_capture() {
        let reg = SensorRegistry::new();
        assert!(reg.decode_packet(&RawFrame::new(&[0x00, 0x01])).is_err());
        assert!(reg.decode_pulses(&SpanSlice(&[])).is_err());
    }
}
