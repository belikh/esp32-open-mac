//! 48-bit IEEE 802.11mc FTM timestamp arithmetic and hardware capture traits.
//!
//! IEEE 802.11mc expresses Time of Departure (`t1`) and Time of Arrival (`t4`)
//! as 48-bit unsigned integers in units of 0.1 nanoseconds (100 picoseconds),
//! wrapping modulo `2^48` (approximately 28.1 seconds).

/// Bitmask for a 48-bit FTM timestamp (`(1 << 48) - 1`).
pub const TIMESTAMP_MASK_48: u64 = (1u64 << 48) - 1;

/// Half the 48-bit timestamp range (`1 << 47`), used for signed wraparound.
pub const TIMESTAMP_HALF_48: u64 = 1u64 << 47;

/// Maximum unsigned value representable in a 48-bit timestamp field.
pub const TIMESTAMP_MAX_48: u64 = TIMESTAMP_MASK_48;

/// Encoded length of a 48-bit timestamp on the wire (bytes).
pub const TIMESTAMP_WIRE_LEN: usize = 6;

/// Encoded length of a ToD/ToA error field on the wire (bytes).
pub const TIMESTAMP_ERROR_WIRE_LEN: usize = 2;

/// Mask for the 15-bit max-error magnitude in ToD/ToA Error fields.
const ERROR_VALUE_MASK: u16 = 0x7FFF;

/// Bit 15 indicates whether the error bound is continuous (`1`) or not (`0`).
const ERROR_NOT_CONTINUOUS_BIT: u16 = 0x8000;

/// Compute the signed 48-bit wraparound difference `a - b` in 0.1 ns ticks.
///
/// The returned value lies in `[-(1 << 47), (1 << 47) - 1]`. Both inputs are
/// masked to 48 bits before subtraction, so callers may pass raw 64-bit
/// hardware counters without pre-masking.
#[inline]
pub const fn diff_48bit(a: u64, b: u64) -> i64 {
    let raw = a.wrapping_sub(b) & TIMESTAMP_MASK_48;
    if raw >= TIMESTAMP_HALF_48 {
        (raw as i64) - ((TIMESTAMP_MASK_48 + 1) as i64)
    } else {
        raw as i64
    }
}

/// Add a signed offset (in 0.1 ns ticks) to a 48-bit timestamp with wraparound.
#[inline]
pub const fn add_48bit(ts: u64, delta: i64) -> u64 {
    ((ts as i128) + (delta as i128)) as u64 & TIMESTAMP_MASK_48
}

/// Mask a timestamp value to 48 bits.
#[inline]
pub const fn mask_48bit(ts: u64) -> u64 {
    ts & TIMESTAMP_MASK_48
}

/// Encode a 48-bit timestamp into 6 little-endian bytes.
#[inline]
pub const fn encode_ts48(ts: u64) -> [u8; TIMESTAMP_WIRE_LEN] {
    let v = ts & TIMESTAMP_MASK_48;
    [
        (v & 0xFF) as u8,
        ((v >> 8) & 0xFF) as u8,
        ((v >> 16) & 0xFF) as u8,
        ((v >> 24) & 0xFF) as u8,
        ((v >> 32) & 0xFF) as u8,
        ((v >> 40) & 0xFF) as u8,
    ]
}

/// Decode a 48-bit timestamp from 6 little-endian bytes.
#[inline]
pub const fn decode_ts48(bytes: [u8; TIMESTAMP_WIRE_LEN]) -> u64 {
    (bytes[0] as u64)
        | ((bytes[1] as u64) << 8)
        | ((bytes[2] as u64) << 16)
        | ((bytes[3] as u64) << 24)
        | ((bytes[4] as u64) << 32)
        | ((bytes[5] as u64) << 40)
}

/// IEEE 802.11mc ToD or ToA Error field (16 bits).
///
/// Bits `0..=14` hold the maximum error in units of 0.1 ns (0..=32767).
/// Bit `15` is the `Not Continuous` flag (IEEE 802.11mc Table 9-53 / 9.6.8.33):
/// `false` means the measurement was taken continuously relative to the
/// previous frame; `true` means it is not continuous.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TimestampError {
    /// Maximum error bound in 0.1 ns ticks (clamped to 15 bits on encode).
    pub max_error_100ps: u16,
    /// `true` when bit 15 (`Not Continuous`) is set.
    pub not_continuous: bool,
}

impl TimestampError {
    /// Create a new error field, clamping `max_error_100ps` to 15 bits.
    #[inline]
    pub const fn new(max_error_100ps: u16, not_continuous: bool) -> Self {
        Self {
            max_error_100ps: max_error_100ps & ERROR_VALUE_MASK,
            not_continuous,
        }
    }

    /// Encode into the 2-byte little-endian wire format.
    #[inline]
    pub const fn to_le_bytes(self) -> [u8; TIMESTAMP_ERROR_WIRE_LEN] {
        let mut raw = self.max_error_100ps & ERROR_VALUE_MASK;
        if self.not_continuous {
            raw |= ERROR_NOT_CONTINUOUS_BIT;
        }
        raw.to_le_bytes()
    }

    /// Decode from the 2-byte little-endian wire format.
    #[inline]
    pub const fn from_le_bytes(bytes: [u8; TIMESTAMP_ERROR_WIRE_LEN]) -> Self {
        let raw = u16::from_le_bytes(bytes);
        Self {
            max_error_100ps: raw & ERROR_VALUE_MASK,
            not_continuous: (raw & ERROR_NOT_CONTINUOUS_BIT) != 0,
        }
    }
}

/// A single hardware-captured TX or RX timestamp with its error bound.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TimestampReading {
    /// 48-bit timestamp in units of 0.1 ns (100 ps).
    pub ts_100ps: u64,
    /// Associated ToD/ToA error field.
    pub error: TimestampError,
}

impl TimestampReading {
    /// Construct a reading with its timestamp masked to 48 bits.
    #[inline]
    pub const fn new(ts_100ps: u64, error: TimestampError) -> Self {
        Self {
            ts_100ps: mask_48bit(ts_100ps),
            error,
        }
    }
}

/// Abstraction over hardware TX/RX timestamp capture.
///
/// Implementations plug in MAC/PHY hardware timestamps (e.g. from ESP-HAL or
/// another bare-metal radio driver) without coupling this crate to ESP-IDF or
/// any RTOS.
pub trait TimestampSource {
    /// Return the current free-running 48-bit clock reading in 0.1 ns units.
    fn now_ts_100ps(&self) -> u64;

    /// Retrieve the captured Time of Departure (`t1` on Responder, `t3` on
    /// Initiator) for the FTM frame sent with the given `dialog_token`.
    fn last_tx_timestamp(&self, dialog_token: u8) -> Option<TimestampReading>;

    /// Retrieve the captured Time of Arrival (`t4` on Responder, `t2` on
    /// Initiator) for the FTM frame/ACK received with the given `dialog_token`.
    fn last_rx_timestamp(&self, dialog_token: u8) -> Option<TimestampReading>;

    /// Return the clock resolution in picoseconds per tick.
    ///
    /// IEEE 802.11mc mandates 100 ps (0.1 ns) ticks.
    fn resolution_ps(&self) -> u32 {
        100
    }
}
