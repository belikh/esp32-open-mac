//! Fixed-point JSON and Home Assistant MQTT discovery formatters.
//!
//! All functions write into caller-supplied byte slices with zero heap
//! allocation and return [`SensorError::BufferTooSmall`] instead of
//! panicking or truncating.

use crate::{SensorError, SensorReading};

/// Metric exposed as a Home Assistant MQTT discovery sensor entity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HaMetric {
    Temperature,
    Humidity,
    WindDirection,
    WindAverage,
    WindGust,
    Rain,
    UvRaw,
    Uvi,
    Illuminance,
    Consumption,
    BatteryLow,
    Leak,
    Backflow,
    NoUseDays,
    Rssi,
}

impl HaMetric {
    /// Short field name matching the JSON output key.
    pub const fn key(self) -> &'static str {
        match self {
            Self::Temperature => "temp_c",
            Self::Humidity => "humidity_pct",
            Self::WindDirection => "wind_dir_deg",
            Self::WindAverage => "wind_avg_cms",
            Self::WindGust => "wind_gust_cms",
            Self::Rain => "rain_mm",
            Self::UvRaw => "uv_raw",
            Self::Uvi => "uvi",
            Self::Illuminance => "lux",
            Self::Consumption => "consumption_units",
            Self::BatteryLow => "battery_low",
            Self::Leak => "leak_flags",
            Self::Backflow => "backflow_flags",
            Self::NoUseDays => "no_use_days",
            Self::Rssi => "rssi_dbm",
        }
    }

    /// Human-readable metric name.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Temperature => "Temperature",
            Self::Humidity => "Humidity",
            Self::WindDirection => "Wind Direction",
            Self::WindAverage => "Wind Average",
            Self::WindGust => "Wind Gust",
            Self::Rain => "Rainfall",
            Self::UvRaw => "UV Raw",
            Self::Uvi => "UV Index",
            Self::Illuminance => "Illuminance",
            Self::Consumption => "Consumption",
            Self::BatteryLow => "Battery Low",
            Self::Leak => "Leak Flags",
            Self::Backflow => "Backflow Flags",
            Self::NoUseDays => "No-Use Days",
            Self::Rssi => "Signal Strength",
        }
    }

    /// Home Assistant `device_class`, if applicable.
    pub const fn device_class(self) -> Option<&'static str> {
        match self {
            Self::Temperature => Some("temperature"),
            Self::Humidity => Some("humidity"),
            Self::WindAverage | Self::WindGust => Some("wind_speed"),
            Self::Rain => Some("precipitation"),
            Self::Illuminance => Some("illuminance"),
            Self::Consumption => Some("water"),
            Self::BatteryLow => Some("battery"),
            Self::Rssi => Some("signal_strength"),
            Self::WindDirection | Self::UvRaw | Self::Uvi | Self::Leak | Self::Backflow | Self::NoUseDays => None,
        }
    }

    /// Home Assistant `unit_of_measurement`, if applicable.
    pub const fn unit(self) -> Option<&'static str> {
        match self {
            Self::Temperature => Some("°C"),
            Self::Humidity => Some("%"),
            Self::WindDirection => Some("°"),
            Self::WindAverage | Self::WindGust => Some("cm/s"),
            Self::Rain => Some("mm"),
            Self::Illuminance => Some("lx"),
            Self::NoUseDays => Some("d"),
            Self::Rssi => Some("dBm"),
            Self::UvRaw | Self::Uvi | Self::Consumption | Self::BatteryLow | Self::Leak | Self::Backflow => None,
        }
    }

    /// `true` for binary sensor entities.
    pub const fn is_binary(self) -> bool {
        matches!(self, Self::BatteryLow)
    }

    /// Home Assistant `state_class`, if applicable.
    pub const fn state_class(self) -> Option<&'static str> {
        match self {
            Self::Rain | Self::Consumption => Some("total_increasing"),
            Self::BatteryLow | Self::Leak | Self::Backflow => None,
            _ => Some("measurement"),
        }
    }
}

struct Writer<'a> {
    buf: &'a mut [u8],
    pos: usize,
}

impl Writer<'_> {
    fn byte(&mut self, b: u8) -> Result<(), SensorError> {
        let slot = self.buf.get_mut(self.pos).ok_or(SensorError::BufferTooSmall)?;
        *slot = b;
        self.pos += 1;
        Ok(())
    }

    fn bytes(&mut self, s: &[u8]) -> Result<(), SensorError> {
        let end = self.pos.checked_add(s.len()).ok_or(SensorError::BufferTooSmall)?;
        let dst = self.buf.get_mut(self.pos..end).ok_or(SensorError::BufferTooSmall)?;
        dst.copy_from_slice(s);
        self.pos = end;
        Ok(())
    }

    fn str(&mut self, s: &str) -> Result<(), SensorError> {
        self.bytes(s.as_bytes())
    }

    fn json_string(&mut self, s: &str) -> Result<(), SensorError> {
        self.byte(b'"')?;
        for b in s.bytes() {
            match b {
                b'"' => self.bytes(b"\\\"")?,
                b'\\' => self.bytes(b"\\\\")?,
                b'\n' => self.bytes(b"\\n")?,
                b'\r' => self.bytes(b"\\r")?,
                b'\t' => self.bytes(b"\\t")?,
                0x00..=0x1F => {
                    const HEX: &[u8; 16] = b"0123456789abcdef";
                    let esc = [b'\\', b'u', b'0', b'0', HEX[(b >> 4) as usize], HEX[(b & 0xF) as usize]];
                    self.bytes(&esc)?;
                }
                _ => self.byte(b)?,
            }
        }
        self.byte(b'"')
    }

    fn u32_dec(&mut self, mut v: u32) -> Result<(), SensorError> {
        let mut tmp = [0u8; 10];
        let mut i = tmp.len();
        loop {
            i -= 1;
            tmp[i] = b'0' + (v % 10) as u8;
            v /= 10;
            if v == 0 {
                break;
            }
        }
        self.bytes(&tmp[i..])
    }

    fn i32_dec(&mut self, v: i32) -> Result<(), SensorError> {
        if v < 0 {
            self.byte(b'-')?;
        }
        self.u32_dec(v.unsigned_abs())
    }

    /// Format a signed tenths value, e.g. `-5` -> `"-0.5"`, `0` -> `"0.0"`.
    fn signed_x10(&mut self, v: i16) -> Result<(), SensorError> {
        if v < 0 {
            self.byte(b'-')?;
        }
        let mag = u32::from(v.unsigned_abs());
        self.u32_dec(mag / 10)?;
        self.byte(b'.')?;
        self.byte(b'0' + (mag % 10) as u8)
    }

    /// Format an unsigned tenths value, e.g. `254` -> `"25.4"`.
    fn unsigned_x10(&mut self, v: u32) -> Result<(), SensorError> {
        self.u32_dec(v / 10)?;
        self.byte(b'.')?;
        self.byte(b'0' + (v % 10) as u8)
    }

    fn key(&mut self, name: &str) -> Result<(), SensorError> {
        self.byte(b',')?;
        self.json_string(name)?;
        self.byte(b':')
    }
}

/// Format a [`SensorReading`] as a compact JSON object into `out`.
///
/// Signed tenths values in `-9..=-1` are formatted with a leading minus sign
/// before the zero (for example `-5` becomes `-0.5`, never `0.-5` or `0.5`).
pub fn format_reading_json(reading: &SensorReading, out: &mut [u8]) -> Result<usize, SensorError> {
    let mut w = Writer { buf: out, pos: 0 };
    w.byte(b'{')?;
    w.str("\"model\":")?;
    w.json_string(reading.model.slug())?;
    w.key("id")?;
    w.u32_dec(reading.sensor_id)?;

    if let Some(ch) = reading.channel {
        w.key("channel")?;
        w.u32_dec(u32::from(ch))?;
    }
    if let Some(low) = reading.battery_low {
        w.key("battery_low")?;
        w.str(if low { "true" } else { "false" })?;
    }
    if let Some(t) = reading.temp_c_x10 {
        w.key("temp_c")?;
        w.signed_x10(t)?;
    }
    if let Some(h) = reading.humidity_pct {
        w.key("humidity_pct")?;
        w.u32_dec(u32::from(h))?;
    }
    if let Some(d) = reading.wind_dir_deg {
        w.key("wind_dir_deg")?;
        w.u32_dec(u32::from(d))?;
    }
    if let Some(v) = reading.wind_avg_cms {
        w.key("wind_avg_cms")?;
        w.u32_dec(u32::from(v))?;
    }
    if let Some(v) = reading.wind_gust_cms {
        w.key("wind_gust_cms")?;
        w.u32_dec(u32::from(v))?;
    }
    if let Some(r) = reading.rain_mm_x10 {
        w.key("rain_mm")?;
        w.unsigned_x10(r)?;
    }
    if let Some(uv) = reading.uv_raw {
        w.key("uv_raw")?;
        w.u32_dec(u32::from(uv))?;
    }
    if let Some(uvi) = reading.uvi {
        w.key("uvi")?;
        w.u32_dec(u32::from(uvi))?;
    }
    if let Some(lx) = reading.lux_x10 {
        w.key("lux")?;
        w.unsigned_x10(lx)?;
    }
    if let Some(c) = reading.consumption_units {
        w.key("consumption_units")?;
        w.u32_dec(c)?;
    }
    if let Some(f) = reading.leak_flags {
        w.key("leak_flags")?;
        w.u32_dec(u32::from(f))?;
    }
    if let Some(f) = reading.backflow_flags {
        w.key("backflow_flags")?;
        w.u32_dec(u32::from(f))?;
    }
    if let Some(d) = reading.no_use_days {
        w.key("no_use_days")?;
        w.u32_dec(u32::from(d))?;
    }
    if let Some(rssi) = reading.rssi_dbm {
        w.key("rssi_dbm")?;
        w.i32_dec(i32::from(rssi))?;
    }
    w.byte(b'}')?;
    Ok(w.pos)
}

/// Format the Home Assistant MQTT discovery topic for a sensor metric.
pub fn format_ha_discovery_topic(
    prefix: &str,
    reading: &SensorReading,
    metric: HaMetric,
    out: &mut [u8],
) -> Result<usize, SensorError> {
    let mut w = Writer { buf: out, pos: 0 };
    w.str(prefix)?;
    if !prefix.ends_with('/') {
        w.byte(b'/')?;
    }
    w.str(if metric.is_binary() { "binary_sensor/" } else { "sensor/" })?;
    w.str(reading.model.slug())?;
    w.byte(b'_')?;
    w.u32_dec(reading.sensor_id)?;
    w.byte(b'/')?;
    w.str(metric.key())?;
    w.str("/config")?;
    Ok(w.pos)
}

/// Format a Home Assistant MQTT discovery JSON payload for one metric.
pub fn format_ha_discovery_json(
    prefix: &str,
    reading: &SensorReading,
    metric: HaMetric,
    out: &mut [u8],
) -> Result<usize, SensorError> {
    let clean_prefix = prefix.strip_suffix('/').unwrap_or(prefix);
    let mut w = Writer { buf: out, pos: 0 };
    w.byte(b'{')?;
    w.str("\"name\":")?;
    w.json_string(metric.name())?;

    w.key("unique_id")?;
    w.byte(b'"')?;
    w.str(reading.model.slug())?;
    w.byte(b'_')?;
    w.u32_dec(reading.sensor_id)?;
    w.byte(b'_')?;
    w.str(metric.key())?;
    w.byte(b'"')?;

    w.key("state_topic")?;
    w.byte(b'"')?;
    // Escape prefix safely in case it contains special JSON characters.
    for b in clean_prefix.bytes() {
        match b {
            b'"' => w.bytes(b"\\\"")?,
            b'\\' => w.bytes(b"\\\\")?,
            0x00..=0x1F => return Err(SensorError::InvalidField),
            _ => w.byte(b)?,
        }
    }
    w.str("/state/")?;
    w.str(reading.model.slug())?;
    w.byte(b'/')?;
    w.u32_dec(reading.sensor_id)?;
    w.byte(b'"')?;

    w.key("value_template")?;
    w.byte(b'"')?;
    if metric.is_binary() {
        w.str("{{ 'ON' if value_json.")?;
        w.str(metric.key())?;
        w.str(" else 'OFF' }}")?;
    } else {
        w.str("{{ value_json.")?;
        w.str(metric.key())?;
        w.str(" }}")?;
    }
    w.byte(b'"')?;

    if let Some(dc) = metric.device_class() {
        w.key("device_class")?;
        w.json_string(dc)?;
    }
    if let Some(sc) = metric.state_class() {
        w.key("state_class")?;
        w.json_string(sc)?;
    }
    if let Some(unit) = metric.unit() {
        w.key("unit_of_measurement")?;
        w.json_string(unit)?;
    }

    w.key("device")?;
    w.str("{\"identifiers\":[\"")?;
    w.str(reading.model.slug())?;
    w.byte(b'_')?;
    w.u32_dec(reading.sensor_id)?;
    w.str("\"],\"name\":")?;
    w.json_string(reading.model.name())?;
    w.key("manufacturer")?;
    w.json_string(reading.model.manufacturer())?;
    w.key("model")?;
    w.json_string(reading.model.name())?;
    w.byte(b'}')?;

    w.byte(b'}')?;
    Ok(w.pos)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Model;

    #[test]
    fn formats_negative_sub_degree_correctly() {
        let mut r = SensorReading::new(Model::TfaKlimaLoggPro, 42);
        r.temp_c_x10 = Some(-5);
        let mut buf = [0u8; 128];
        let n = format_reading_json(&r, &mut buf).unwrap();
        let s = core::str::from_utf8(&buf[..n]).unwrap();
        assert_eq!(s, r#"{"model":"klimalogg","id":42,"temp_c":-0.5}"#);

        r.temp_c_x10 = Some(-1);
        let n = format_reading_json(&r, &mut buf).unwrap();
        assert!(core::str::from_utf8(&buf[..n]).unwrap().contains("\"temp_c\":-0.1"));

        r.temp_c_x10 = Some(-9);
        let n = format_reading_json(&r, &mut buf).unwrap();
        assert!(core::str::from_utf8(&buf[..n]).unwrap().contains("\"temp_c\":-0.9"));

        r.temp_c_x10 = Some(-123);
        let n = format_reading_json(&r, &mut buf).unwrap();
        assert!(core::str::from_utf8(&buf[..n]).unwrap().contains("\"temp_c\":-12.3"));

        r.temp_c_x10 = Some(0);
        let n = format_reading_json(&r, &mut buf).unwrap();
        assert!(core::str::from_utf8(&buf[..n]).unwrap().contains("\"temp_c\":0.0"));

        r.temp_c_x10 = Some(5);
        let n = format_reading_json(&r, &mut buf).unwrap();
        assert!(core::str::from_utf8(&buf[..n]).unwrap().contains("\"temp_c\":0.5"));
    }

    #[test]
    fn formats_all_fields_and_ha_discovery() {
        let mut r = SensorReading::new(Model::FineOffsetWh65b, 0x5A);
        r.channel = Some(1);
        r.battery_low = Some(true);
        r.temp_c_x10 = Some(215);
        r.humidity_pct = Some(60);
        r.rain_mm_x10 = Some(254);
        r.lux_x10 = Some(1005);
        r.rssi_dbm = Some(-72);
        let mut buf = [0u8; 512];
        let n = format_reading_json(&r, &mut buf).unwrap();
        let s = core::str::from_utf8(&buf[..n]).unwrap();
        assert!(s.contains("\"rain_mm\":25.4"));
        assert!(s.contains("\"lux\":100.5"));
        assert!(s.contains("\"battery_low\":true"));
        assert!(s.contains("\"rssi_dbm\":-72"));

        let tn = format_ha_discovery_topic("homeassistant", &r, HaMetric::Temperature, &mut buf).unwrap();
        assert_eq!(
            core::str::from_utf8(&buf[..tn]).unwrap(),
            "homeassistant/sensor/wh65b_90/temp_c/config"
        );
        let dn = format_ha_discovery_json("homeassistant", &r, HaMetric::Temperature, &mut buf).unwrap();
        let ds = core::str::from_utf8(&buf[..dn]).unwrap();
        assert!(ds.contains("\"device_class\":\"temperature\""));
        assert!(ds.contains("\"unit_of_measurement\":\"°C\""));
        assert!(ds.contains("\"unique_id\":\"wh65b_90_temp_c\""));

        let bn = format_ha_discovery_topic("ha/", &r, HaMetric::BatteryLow, &mut buf).unwrap();
        assert_eq!(
            core::str::from_utf8(&buf[..bn]).unwrap(),
            "ha/binary_sensor/wh65b_90/battery_low/config"
        );
    }

    #[test]
    fn tiny_buffer_returns_error_without_panic() {
        let mut r = SensorReading::new(Model::OregonOsv3, 7);
        r.temp_c_x10 = Some(-5);
        let mut tiny = [0u8; 4];
        assert_eq!(format_reading_json(&r, &mut tiny), Err(SensorError::BufferTooSmall));
        assert_eq!(
            format_ha_discovery_json("homeassistant", &r, HaMetric::Temperature, &mut tiny),
            Err(SensorError::BufferTooSmall)
        );
        assert_eq!(
            format_ha_discovery_topic("homeassistant", &r, HaMetric::Temperature, &mut tiny),
            Err(SensorError::BufferTooSmall)
        );
    }

    #[test]
    fn json_escapes_special_characters() {
        let mut buf = [0u8; 64];
        let mut w = Writer { buf: &mut buf, pos: 0 };
        w.json_string("a\"b\\c\n\x01").unwrap();
        let n = w.pos;
        assert_eq!(&buf[..n], br#""a\"b\\c\n\u0001""#);
    }
}
