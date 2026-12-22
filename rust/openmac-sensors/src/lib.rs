//! Clean-room `#![no_std]` weather and utility-meter sensor decoders (`G-25`).
//!
//! The crate is radio agnostic: decoders consume either a [`PulseTrain`]
//! (run-length OOK spans from any receiver) or a [`PacketFrame`] (bytes from
//! any FSK/packet engine). Four decoders are provided, written from the
//! publicly documented wire formats only:
//!
//! - Fine Offset WH65B (`wh65b`, FSK packet)
//! - TFA KlimaLogg Pro (`klimalogg`, FSK packet)
//! - Oregon Scientific v3 (`oregon_osv3`, OOK Manchester or nibble frame)
//! - Neptune R900 (`neptune_r900`, OOK Manchester or packet)
//!
//! [`registry::SensorRegistry`] dispatches an unknown capture to all of them.
//! [`format`] renders readings as JSON and Home Assistant MQTT discovery
//! payloads into caller-supplied buffers. Everything is receive/decode only,
//! allocation free and uses fixed-point values.

#![no_std]
#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

pub mod format;
pub mod klimalogg;
pub mod neptune_r900;
pub mod oregon_osv3;
pub mod registry;
pub mod wh65b;

pub use format::{format_ha_discovery_json, format_ha_discovery_topic, format_reading_json, HaMetric};
pub use registry::SensorRegistry;

/// Errors returned by the decoders and formatters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SensorError {
    /// Output buffer too small.
    BufferTooSmall,
    /// Frame length does not match the protocol.
    BadLength,
    /// Family code, preamble or sync pattern not found.
    BadSignature,
    /// Additive or nibble-sum checksum mismatch.
    BadChecksum,
    /// CRC mismatch.
    BadCrc,
    /// A field holds a value outside its valid range.
    InvalidField,
    /// A nibble is not valid for its field (for example, not BCD).
    InvalidNibble,
    /// Manchester coding violated (phase slip or missing transition).
    ManchesterError,
    /// Capture ended before the message did.
    Truncated,
    /// No decoder recognised the capture.
    NoMatch,
    /// More than one decoder accepted the capture.
    Ambiguous,
}

/// One run of constant level in an OOK capture.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PulseSpan {
    /// `true` while the carrier is present.
    pub high: bool,
    /// Duration in microseconds.
    pub width_us: u32,
}

impl PulseSpan {
    pub const fn new(high: bool, width_us: u32) -> Self {
        Self { high, width_us }
    }
}

/// A radio-agnostic sequence of [`PulseSpan`]s.
pub trait PulseTrain {
    /// Number of spans.
    fn len(&self) -> usize;
    /// Span at `index`, if any.
    fn get(&self, index: usize) -> Option<PulseSpan>;
    /// `true` when there are no spans.
    fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// A radio-agnostic received packet.
pub trait PacketFrame {
    /// Packet bytes, with any radio preamble and sync already removed.
    fn bytes(&self) -> &[u8];
    /// Received signal strength, if the radio reported it.
    fn rssi_dbm(&self) -> Option<i16> {
        None
    }
}

/// [`PulseTrain`] over a borrowed slice.
#[derive(Debug, Clone, Copy)]
pub struct SpanSlice<'a>(pub &'a [PulseSpan]);

impl PulseTrain for SpanSlice<'_> {
    fn len(&self) -> usize {
        self.0.len()
    }
    fn get(&self, index: usize) -> Option<PulseSpan> {
        self.0.get(index).copied()
    }
}

impl<const N: usize> PulseTrain for [PulseSpan; N] {
    fn len(&self) -> usize {
        N
    }
    fn get(&self, index: usize) -> Option<PulseSpan> {
        <[PulseSpan]>::get(self, index).copied()
    }
}

/// [`PacketFrame`] over a borrowed byte slice.
#[derive(Debug, Clone, Copy)]
pub struct RawFrame<'a> {
    pub bytes: &'a [u8],
    pub rssi_dbm: Option<i16>,
}

impl<'a> RawFrame<'a> {
    pub const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, rssi_dbm: None }
    }
}

impl PacketFrame for RawFrame<'_> {
    fn bytes(&self) -> &[u8] {
        self.bytes
    }
    fn rssi_dbm(&self) -> Option<i16> {
        self.rssi_dbm
    }
}

/// Decodes a pulse capture.
pub trait PulseDecoder {
    fn decode_pulses(&self, train: &dyn PulseTrain) -> Result<SensorReading, SensorError>;
}

/// Decodes a packet.
pub trait PacketDecoder {
    fn decode_packet(&self, frame: &dyn PacketFrame) -> Result<SensorReading, SensorError>;
}

/// Supported sensor models.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Model {
    FineOffsetWh65b,
    TfaKlimaLoggPro,
    OregonOsv3,
    NeptuneR900,
}

impl Model {
    /// Lower-case identifier suitable for topics and unique IDs.
    pub const fn slug(self) -> &'static str {
        match self {
            Self::FineOffsetWh65b => "wh65b",
            Self::TfaKlimaLoggPro => "klimalogg",
            Self::OregonOsv3 => "oregon_osv3",
            Self::NeptuneR900 => "neptune_r900",
        }
    }

    /// Human-readable model name.
    pub const fn name(self) -> &'static str {
        match self {
            Self::FineOffsetWh65b => "Fine Offset WH65B",
            Self::TfaKlimaLoggPro => "TFA KlimaLogg Pro",
            Self::OregonOsv3 => "Oregon Scientific v3",
            Self::NeptuneR900 => "Neptune R900",
        }
    }

    /// Manufacturer name.
    pub const fn manufacturer(self) -> &'static str {
        match self {
            Self::FineOffsetWh65b => "Fine Offset",
            Self::TfaKlimaLoggPro => "TFA Dostmann",
            Self::OregonOsv3 => "Oregon Scientific",
            Self::NeptuneR900 => "Neptune",
        }
    }
}

/// A decoded sensor reading in fixed-point units.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SensorReading {
    pub model: Model,
    pub sensor_id: u32,
    pub channel: Option<u8>,
    pub battery_low: Option<bool>,
    /// Temperature in tenths of a degree Celsius.
    pub temp_c_x10: Option<i16>,
    pub humidity_pct: Option<u8>,
    pub wind_dir_deg: Option<u16>,
    /// Average wind speed in centimetres per second.
    pub wind_avg_cms: Option<u16>,
    /// Gust speed in centimetres per second.
    pub wind_gust_cms: Option<u16>,
    /// Cumulative rainfall in tenths of a millimetre.
    pub rain_mm_x10: Option<u32>,
    pub uv_raw: Option<u16>,
    pub uvi: Option<u8>,
    /// Illuminance in tenths of a lux.
    pub lux_x10: Option<u32>,
    pub consumption_units: Option<u32>,
    pub leak_flags: Option<u8>,
    pub backflow_flags: Option<u8>,
    pub no_use_days: Option<u8>,
    pub rssi_dbm: Option<i16>,
}

impl SensorReading {
    /// A reading with every optional field unset.
    pub const fn new(model: Model, sensor_id: u32) -> Self {
        Self {
            model,
            sensor_id,
            channel: None,
            battery_low: None,
            temp_c_x10: None,
            humidity_pct: None,
            wind_dir_deg: None,
            wind_avg_cms: None,
            wind_gust_cms: None,
            rain_mm_x10: None,
            uv_raw: None,
            uvi: None,
            lux_x10: None,
            consumption_units: None,
            leak_flags: None,
            backflow_flags: None,
            no_use_days: None,
            rssi_dbm: None,
        }
    }
}

/// CRC-8, polynomial `0x31`, init `0x00`, no reflection, no final XOR.
pub fn crc8_31(data: &[u8]) -> u8 {
    let mut crc = 0u8;
    for &b in data {
        crc ^= b;
        for _ in 0..8 {
            crc = if crc & 0x80 != 0 { (crc << 1) ^ 0x31 } else { crc << 1 };
        }
    }
    crc
}

/// CRC-16, polynomial `0x8005`, init `0x0000`, no reflection, no final XOR.
pub fn crc16_8005(data: &[u8]) -> u16 {
    let mut crc = 0u16;
    for &b in data {
        crc ^= u16::from(b) << 8;
        for _ in 0..8 {
            crc = if crc & 0x8000 != 0 { (crc << 1) ^ 0x8005 } else { crc << 1 };
        }
    }
    crc
}

/// Run-length OOK to half-bit chip stream, shared by the Manchester
/// decoders. Chips are stored as a bit set so no heap is needed.
#[derive(Debug, Clone)]
pub(crate) struct ChipStream<const WORDS: usize> {
    words: [u64; WORDS],
    len: usize,
}

impl<const WORDS: usize> ChipStream<WORDS> {
    pub(crate) const CAPACITY: usize = WORDS * 64;

    /// Quantise spans to multiples of `half_us` (1 or 2 chips per span, ±35 %).
    /// Leading spans that do not fit (idle gap) are skipped; the stream ends
    /// at the first misfit afterwards or when spans stop alternating.
    pub(crate) fn from_train(train: &dyn PulseTrain, half_us: u32) -> Self {
        let mut s = Self { words: [0; WORDS], len: 0 };
        let mut prev_high: Option<bool> = None;
        for i in 0..train.len() {
            let Some(span) = train.get(i) else { break };
            let half = u64::from(half_us);
            let width = u64::from(span.width_us);
            let n = (width + half / 2) / half;
            let nominal = n * half;
            let fits = (1..=2).contains(&n) && width.abs_diff(nominal) * 100 <= half * 35;
            if !fits {
                if s.len == 0 {
                    prev_high = None;
                    continue;
                }
                break;
            }
            if prev_high == Some(span.high) {
                break;
            }
            prev_high = Some(span.high);
            for _ in 0..n {
                if s.len == Self::CAPACITY {
                    return s;
                }
                if span.high {
                    s.words[s.len / 64] |= 1 << (s.len % 64);
                }
                s.len += 1;
            }
        }
        s
    }

    pub(crate) const fn len(&self) -> usize {
        self.len
    }

    pub(crate) fn get(&self, i: usize) -> bool {
        self.words[i / 64] >> (i % 64) & 1 != 0
    }
}
