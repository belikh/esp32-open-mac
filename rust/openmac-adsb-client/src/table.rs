//! Fixed-slot zero-allocation aircraft table with wrapping-safe staleness
//! eviction and strictly escaped JSON serialisation.

use crate::sbs::{SbsMessage, MAX_CALLSIGN_LEN};
use crate::AdsbError;

/// Maximum number of simultaneously tracked aircraft.
pub const MAX_AIRCRAFT: usize = 64;

/// Wrapping-safe elapsed time calculation for `u64` millisecond timestamps.
#[inline]
pub const fn wrapping_age_u64(now_ms: u64, last_seen_ms: u64) -> u64 {
    now_ms.wrapping_sub(last_seen_ms)
}

/// Wrapping-safe elapsed time calculation for `u32` millisecond timestamps.
#[inline]
pub const fn wrapping_age_u32(now_ms: u32, last_seen_ms: u32) -> u32 {
    now_ms.wrapping_sub(last_seen_ms)
}

/// Merged aircraft state tracked in a single table slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AircraftEntry {
    pub icao: u32,
    pub callsign: [u8; MAX_CALLSIGN_LEN],
    pub callsign_len: u8,
    pub altitude_ft: Option<i32>,
    pub ground_speed_x10_kt: Option<u32>,
    pub track_x10_deg: Option<u32>,
    pub lat_e6: Option<i32>,
    pub lon_e6: Option<i32>,
    pub vertical_rate_fpm: Option<i32>,
    pub squawk: Option<u16>,
    pub on_ground: Option<bool>,
    pub last_seen_ms: u64,
    pub msg_count: u32,
}

impl AircraftEntry {
    fn from_msg(msg: &SbsMessage, now_ms: u64) -> Self {
        Self {
            icao: msg.icao,
            callsign: msg.callsign,
            callsign_len: msg.callsign_len,
            altitude_ft: msg.altitude_ft,
            ground_speed_x10_kt: msg.ground_speed_x10_kt,
            track_x10_deg: msg.track_x10_deg,
            lat_e6: msg.lat_e6,
            lon_e6: msg.lon_e6,
            vertical_rate_fpm: msg.vertical_rate_fpm,
            squawk: msg.squawk,
            on_ground: msg.on_ground,
            last_seen_ms: now_ms,
            msg_count: 1,
        }
    }

    fn merge(&mut self, msg: &SbsMessage, now_ms: u64) {
        if msg.callsign_len > 0 {
            self.callsign = msg.callsign;
            self.callsign_len = msg.callsign_len;
        }
        if msg.altitude_ft.is_some() {
            self.altitude_ft = msg.altitude_ft;
        }
        if msg.ground_speed_x10_kt.is_some() {
            self.ground_speed_x10_kt = msg.ground_speed_x10_kt;
        }
        if msg.track_x10_deg.is_some() {
            self.track_x10_deg = msg.track_x10_deg;
        }
        if msg.lat_e6.is_some() {
            self.lat_e6 = msg.lat_e6;
        }
        if msg.lon_e6.is_some() {
            self.lon_e6 = msg.lon_e6;
        }
        if msg.vertical_rate_fpm.is_some() {
            self.vertical_rate_fpm = msg.vertical_rate_fpm;
        }
        if msg.squawk.is_some() {
            self.squawk = msg.squawk;
        }
        if msg.on_ground.is_some() {
            self.on_ground = msg.on_ground;
        }
        self.last_seen_ms = now_ms;
        self.msg_count = self.msg_count.wrapping_add(1);
    }
}

/// Fixed-capacity zero-allocation ADS-B aircraft table.
pub struct AircraftTable {
    slots: [Option<AircraftEntry>; MAX_AIRCRAFT],
}

impl Default for AircraftTable {
    fn default() -> Self {
        Self::new()
    }
}

impl AircraftTable {
    /// Construct an empty aircraft table.
    pub const fn new() -> Self {
        Self {
            slots: [None; MAX_AIRCRAFT],
        }
    }

    /// Return the number of active aircraft slots.
    pub fn len(&self) -> usize {
        self.slots.iter().filter(|s| s.is_some()).count()
    }

    /// Return `true` when no aircraft are currently tracked.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Look up an aircraft entry by 24-bit ICAO address.
    pub fn get(&self, icao: u32) -> Option<&AircraftEntry> {
        self.slots
            .iter()
            .filter_map(|s| s.as_ref())
            .find(|e| e.icao == icao)
    }

    /// Insert or merge an SBS message into the table at timestamp `now_ms`.
    pub fn update(&mut self, msg: &SbsMessage, now_ms: u64) -> Result<&AircraftEntry, AdsbError> {
        if let Some(slot) = self
            .slots
            .iter_mut()
            .find(|s| s.is_some_and(|e| e.icao == msg.icao))
        {
            if let Some(entry) = slot.as_mut() {
                entry.merge(msg, now_ms);
            }
            return slot.as_ref().ok_or(AdsbError::TableFull);
        }
        if let Some(free) = self.slots.iter_mut().find(|s| s.is_none()) {
            *free = Some(AircraftEntry::from_msg(msg, now_ms));
            return free.as_ref().ok_or(AdsbError::TableFull);
        }
        Err(AdsbError::TableFull)
    }

    /// Evict every aircraft whose wrapping `u64` age is `>= max_age_ms`.
    pub fn evict_stale(&mut self, now_ms: u64, max_age_ms: u64) -> usize {
        let mut evicted = 0usize;
        for slot in &mut self.slots {
            if let Some(entry) = slot {
                if wrapping_age_u64(now_ms, entry.last_seen_ms) >= max_age_ms {
                    *slot = None;
                    evicted += 1;
                }
            }
        }
        evicted
    }

    /// Evict every aircraft whose wrapping `u32` age is `>= max_age_ms`.
    pub fn evict_stale_u32(&mut self, now_ms: u32, max_age_ms: u32) -> usize {
        let mut evicted = 0usize;
        for slot in &mut self.slots {
            if let Some(entry) = slot {
                if wrapping_age_u32(now_ms, entry.last_seen_ms as u32) >= max_age_ms {
                    *slot = None;
                    evicted += 1;
                }
            }
        }
        evicted
    }

    /// Format the table as strictly escaped JSON (`{"aircraft":[...]}`) into `out`.
    pub fn format_json(&self, out: &mut [u8]) -> Result<usize, AdsbError> {
        let mut w = BufWriter { buf: out, pos: 0 };
        w.write_bytes(b"{\"aircraft\":[")?;
        let mut first = true;
        for entry in self.slots.iter().filter_map(|s| s.as_ref()) {
            if !first {
                w.write_bytes(b",")?;
            }
            first = false;
            w.write_bytes(b"{\"icao\":\"")?;
            w.write_hex24(entry.icao)?;
            w.write_bytes(b"\"")?;

            if entry.callsign_len > 0 {
                let cs_len = (entry.callsign_len as usize).min(MAX_CALLSIGN_LEN);
                w.write_bytes(b",\"callsign\":\"")?;
                w.write_json_escaped(&entry.callsign[..cs_len])?;
                w.write_bytes(b"\"")?;
            }
            if let Some(alt) = entry.altitude_ft {
                w.write_bytes(b",\"alt_ft\":")?;
                w.write_i64(alt as i64)?;
            }
            if let Some(gs) = entry.ground_speed_x10_kt {
                w.write_bytes(b",\"gs_kt\":")?;
                w.write_fixed(gs as i64, 1)?;
            }
            if let Some(trk) = entry.track_x10_deg {
                w.write_bytes(b",\"track_deg\":")?;
                w.write_fixed(trk as i64, 1)?;
            }
            if let Some(lat) = entry.lat_e6 {
                w.write_bytes(b",\"lat\":")?;
                w.write_fixed(lat as i64, 6)?;
            }
            if let Some(lon) = entry.lon_e6 {
                w.write_bytes(b",\"lon\":")?;
                w.write_fixed(lon as i64, 6)?;
            }
            if let Some(vr) = entry.vertical_rate_fpm {
                w.write_bytes(b",\"vr_fpm\":")?;
                w.write_i64(vr as i64)?;
            }
            if let Some(sq) = entry.squawk {
                w.write_bytes(b",\"squawk\":\"")?;
                w.write_octal4(sq)?;
                w.write_bytes(b"\"")?;
            }
            if let Some(gnd) = entry.on_ground {
                w.write_bytes(if gnd {
                    b",\"on_ground\":true"
                } else {
                    b",\"on_ground\":false"
                })?;
            }
            w.write_bytes(b",\"msgs\":")?;
            w.write_u64(entry.msg_count as u64)?;
            w.write_bytes(b"}")?;
        }
        w.write_bytes(b"]}")?;
        Ok(w.pos)
    }
}

struct BufWriter<'a> {
    buf: &'a mut [u8],
    pos: usize,
}

impl<'a> BufWriter<'a> {
    fn write_byte(&mut self, b: u8) -> Result<(), AdsbError> {
        if self.pos >= self.buf.len() {
            return Err(AdsbError::BufferTooSmall);
        }
        self.buf[self.pos] = b;
        self.pos += 1;
        Ok(())
    }

    fn write_bytes(&mut self, bytes: &[u8]) -> Result<(), AdsbError> {
        if self.pos + bytes.len() > self.buf.len() {
            return Err(AdsbError::BufferTooSmall);
        }
        self.buf[self.pos..self.pos + bytes.len()].copy_from_slice(bytes);
        self.pos += bytes.len();
        Ok(())
    }

    fn write_hex_nibble(&mut self, n: u8) -> Result<(), AdsbError> {
        const HEX: &[u8; 16] = b"0123456789ABCDEF";
        self.write_byte(HEX[(n & 0x0F) as usize])
    }

    fn write_hex24(&mut self, val: u32) -> Result<(), AdsbError> {
        for shift in (0..6).rev() {
            self.write_hex_nibble(((val >> (shift * 4)) & 0x0F) as u8)?;
        }
        Ok(())
    }

    fn write_octal4(&mut self, sq: u16) -> Result<(), AdsbError> {
        for shift in (0..4).rev() {
            self.write_byte(b'0' + (((sq >> (shift * 3)) & 0x07) as u8))?;
        }
        Ok(())
    }

    fn write_u64(&mut self, mut val: u64) -> Result<(), AdsbError> {
        let mut tmp = [0u8; 20];
        let mut idx = 0usize;
        if val == 0 {
            return self.write_byte(b'0');
        }
        while val > 0 {
            tmp[idx] = b'0' + (val % 10) as u8;
            val /= 10;
            idx += 1;
        }
        while idx > 0 {
            idx -= 1;
            self.write_byte(tmp[idx])?;
        }
        Ok(())
    }

    fn write_i64(&mut self, val: i64) -> Result<(), AdsbError> {
        if val < 0 {
            self.write_byte(b'-')?;
            self.write_u64(val.unsigned_abs())
        } else {
            self.write_u64(val as u64)
        }
    }

    fn write_fixed(&mut self, val: i64, scale: u32) -> Result<(), AdsbError> {
        if val < 0 {
            self.write_byte(b'-')?;
        }
        let mag = val.unsigned_abs();
        let mut div = 1u64;
        for _ in 0..scale {
            div *= 10;
        }
        self.write_u64(mag / div)?;
        self.write_byte(b'.')?;
        let mut frac = mag % div;
        let mut digits = [b'0'; 9];
        for i in (0..scale as usize).rev() {
            digits[i] = b'0' + (frac % 10) as u8;
            frac /= 10;
        }
        self.write_bytes(&digits[..scale as usize])
    }

    fn write_json_escaped(&mut self, bytes: &[u8]) -> Result<(), AdsbError> {
        for &b in bytes {
            match b {
                b'"' => self.write_bytes(b"\\\"")?,
                b'\\' => self.write_bytes(b"\\\\")?,
                0x08 => self.write_bytes(b"\\b")?,
                0x0C => self.write_bytes(b"\\f")?,
                b'\n' => self.write_bytes(b"\\n")?,
                b'\r' => self.write_bytes(b"\\r")?,
                b'\t' => self.write_bytes(b"\\t")?,
                0x00..=0x1F | 0x7F..=0xFF => {
                    self.write_bytes(b"\\u00")?;
                    self.write_hex_nibble(b >> 4)?;
                    self.write_hex_nibble(b & 0x0F)?;
                }
                _ => self.write_byte(b)?,
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sbs::parse_sbs_line;

    #[test]
    fn merges_messages_and_enforces_table_capacity() {
        let mut table = AircraftTable::new();
        let m1 = parse_sbs_line(b"MSG,1,1,1,7C6B2D,1,,,,,QFA400").unwrap();
        let m3 = parse_sbs_line(b"MSG,3,1,1,7C6B2D,1,,,,,,35000,,,-27.4698,153.0251,,,,,,").unwrap();
        table.update(&m1, 1_000).unwrap();
        table.update(&m3, 1_500).unwrap();

        let ac = table.get(0x7C6B2D).unwrap();
        assert_eq!(&ac.callsign[..ac.callsign_len as usize], b"QFA400");
        assert_eq!(ac.altitude_ft, Some(35_000));
        assert_eq!(ac.msg_count, 2);

        for i in 1..MAX_AIRCRAFT {
            let mut m = m1;
            m.icao = i as u32;
            table.update(&m, 2_000).unwrap();
        }
        assert_eq!(table.len(), MAX_AIRCRAFT);
        let mut overflow = m1;
        overflow.icao = 0xFFFFFF;
        assert_eq!(table.update(&overflow, 2_000), Err(AdsbError::TableFull));
    }

    #[test]
    fn wrapping_staleness_eviction_u64_and_u32() {
        let mut table = AircraftTable::new();
        let m = parse_sbs_line(b"MSG,1,1,1,ABCDEF,1,,,,,VOZ100").unwrap();
        table.update(&m, u64::MAX - 500).unwrap();
        assert_eq!(table.evict_stale(498, 1_000), 0);
        assert_eq!(table.evict_stale(499, 1_000), 1);
        assert!(table.is_empty());

        table.update(&m, (u32::MAX - 200) as u64).unwrap();
        assert_eq!(table.evict_stale_u32(798, 1_000), 0);
        assert_eq!(table.evict_stale_u32(799, 1_000), 1);
    }

    #[test]
    fn json_escapes_special_and_control_bytes() {
        let mut table = AircraftTable::new();
        let mut msg = parse_sbs_line(b"MSG,3,1,1,00ABCD,1,,,,,,-100,,,-0.5,120.25,,,0,0,0,1").unwrap();
        msg.callsign = *b"A\"\\B\n\x01\x7F ";
        msg.callsign_len = 7;
        table.update(&msg, 100).unwrap();

        let mut buf = [0u8; 512];
        let n = table.format_json(&mut buf).unwrap();
        let json = core::str::from_utf8(&buf[..n]).unwrap();
        assert_eq!(
            json,
            r#"{"aircraft":[{"icao":"00ABCD","callsign":"A\"\\B\n\u0001\u007F","alt_ft":-100,"lat":-0.500000,"lon":120.250000,"on_ground":true,"msgs":1}]}"#
        );

        let mut tiny = [0u8; 16];
        assert_eq!(table.format_json(&mut tiny), Err(AdsbError::BufferTooSmall));

        // Out-of-bounds public callsign_len must clamp safely instead of panicking.
        let mut msg2 = parse_sbs_line(b"MSG,1,1,1,112233,1,,,,,ABCDEFGH").unwrap();
        msg2.callsign_len = 9;
        let mut t2 = AircraftTable::new();
        t2.update(&msg2, 100).unwrap();
        let n2 = t2.format_json(&mut buf).unwrap();
        let json2 = core::str::from_utf8(&buf[..n2]).unwrap();
        assert!(json2.contains(r#""callsign":"ABCDEFGH""#));
    }
}
