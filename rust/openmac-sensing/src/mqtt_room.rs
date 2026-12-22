//! ESPresense / Home Assistant `mqtt_room` JSON formatter with strict RFC 8259 string escaping.

use core::fmt::{self, Write};

use crate::presence::PresenceReport;
use crate::SensingError;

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

fn write_json_escaped(w: &mut impl Write, s: &str) -> fmt::Result {
    w.write_char('"')?;
    for ch in s.chars() {
        match ch {
            '"' => w.write_str("\\\"")?,
            '\\' => w.write_str("\\\\")?,
            '\u{08}' => w.write_str("\\b")?,
            '\u{0C}' => w.write_str("\\f")?,
            '\n' => w.write_str("\\n")?,
            '\r' => w.write_str("\\r")?,
            '\t' => w.write_str("\\t")?,
            c if (c as u32) < 0x20 => {
                write!(w, "\\u{:04x}", c as u32)?;
            }
            c => w.write_char(c)?,
        }
    }
    w.write_char('"')
}

fn write_fixed2(w: &mut impl Write, val: f32) -> fmt::Result {
    let v = if val.is_finite() { val } else { 0.0 };
    let negative = v < 0.0;
    let scaled = ((if negative { -v } else { v }) * 100.0 + 0.5) as u64;
    if negative && scaled > 0 {
        w.write_char('-')?;
    }
    write!(w, "{}.{:02}", scaled / 100, scaled % 100)
}

fn write_fixed3_permille(w: &mut impl Write, pm: u16) -> fmt::Result {
    let c = pm.min(1000);
    write!(w, "{}.{:03}", c / 1000, c % 1000)
}

fn write_report(w: &mut impl Write, report: &PresenceReport<'_>) -> fmt::Result {
    w.write_str("{\"id\":")?;
    write_json_escaped(w, report.id)?;
    w.write_str(",\"name\":")?;
    write_json_escaped(w, report.name)?;
    w.write_str(",\"distance\":")?;
    write_fixed2(w, report.distance_m)?;
    write!(
        w,
        ",\"rssi\":{},\"presence\":\"{}\",\"motion\":{},\"breathing_bpm\":",
        report.rssi_dbm,
        report.state.as_str(),
        if report.motion { "true" } else { "false" }
    )?;
    match report.breathing_bpm_x10 {
        Some(bpm_x10) => write!(w, "{}.{}", bpm_x10 / 10, bpm_x10 % 10)?,
        None => w.write_str("null")?,
    }
    w.write_str(",\"confidence\":")?;
    write_fixed3_permille(w, report.confidence_permille)?;
    w.write_char('}')
}

/// Format a [`PresenceReport`] as single-line `mqtt_room` JSON into caller slice `out`.
///
/// Returns the number of UTF-8 bytes written, or `SensingError::BufferTooSmall` if `out`
/// cannot hold the full JSON document.
pub fn format_mqtt_room_json(
    report: &PresenceReport<'_>,
    out: &mut [u8],
) -> Result<usize, SensingError> {
    let mut w = SliceWriter::new(out);
    if write_report(&mut w, report).is_err() || w.overflow {
        return Err(SensingError::BufferTooSmall {
            needed: w.pos.saturating_add(1),
            actual: w.buf.len(),
        });
    }
    Ok(w.pos)
}

/// Allocate and return a single-line `mqtt_room` JSON string.
#[cfg(feature = "alloc")]
pub fn format_mqtt_room_json_string(report: &PresenceReport<'_>) -> alloc::string::String {
    let mut s = alloc::string::String::new();
    let _ = write_report(&mut s, report);
    s
}
