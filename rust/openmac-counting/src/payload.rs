//! Privacy-safe MQTT/JSON summary formatter (zero raw MACs, salts, or tokens).

use core::fmt::{self, Write};

use crate::tracker::PaxSnapshot;
use crate::CountingError;

struct SliceWriter<'a> {
    buf: &'a mut [u8],
    pos: usize,
    overflow: bool,
}

impl<'a> SliceWriter<'a> {
    fn new(buf: &'a mut [u8]) -> Self {
        Self {
            buf,
            pos: 0,
            overflow: false,
        }
    }
}

impl Write for SliceWriter<'_> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let bytes = s.as_bytes();
        if self.pos + bytes.len() > self.buf.len() {
            self.overflow = true;
            return Err(fmt::Error);
        }
        self.buf[self.pos..self.pos + bytes.len()].copy_from_slice(bytes);
        self.pos += bytes.len();
        Ok(())
    }
}

fn write_pax_json(w: &mut impl Write, snap: &PaxSnapshot) -> fmt::Result {
    write!(
        w,
        "{{\"epoch\":{},\"window_s\":{},\"ts_ms\":{},\"wifi\":{},\"ble\":{},\"total\":{},\"coalesced\":{},\"dropped_multicast\":{},\"evictions\":{},\"saturated\":{},\"dwell_mean_s\":{},\"dwell_median_s\":{},\"dwell_buckets\":{{\"lt_1m\":{},\"m1_5\":{},\"m5_15\":{},\"gt_15m\":{}}}}}",
        snap.epoch,
        snap.window_s,
        snap.ts_ms,
        snap.wifi_unique,
        snap.ble_unique,
        snap.total_unique,
        snap.randomised_coalesced,
        snap.multicast_dropped,
        snap.table_evictions,
        if snap.saturated { "true" } else { "false" },
        snap.dwell_mean_s,
        snap.dwell_median_s,
        snap.dwell_buckets.under_1m,
        snap.dwell_buckets.from_1_to_5m,
        snap.dwell_buckets.from_5_to_15m,
        snap.dwell_buckets.over_15m,
    )
}

/// Format a privacy-safe [`PaxSnapshot`] as single-line JSON into `out`.
pub fn format_pax_json(snap: &PaxSnapshot, out: &mut [u8]) -> Result<usize, CountingError> {
    let mut w = SliceWriter::new(out);
    if write_pax_json(&mut w, snap).is_err() || w.overflow {
        return Err(CountingError::BufferTooSmall {
            needed: w.pos.saturating_add(1),
            actual: w.buf.len(),
        });
    }
    Ok(w.pos)
}

/// Allocating wrapper returning a single-line JSON string.
#[cfg(feature = "alloc")]
pub fn format_pax_json_string(snap: &PaxSnapshot) -> alloc::string::String {
    let mut s = alloc::string::String::new();
    let _ = write_pax_json(&mut s, snap);
    s
}
