//! Alloc-free Wi-Fi Easy Connect (DPP) bootstrapping URI parser (`DPP:...;;`).

use crate::DppError;

/// Maximum number of `(operating_class, channel)` entries captured from a URI.
pub const MAX_URI_CHANNELS: usize = 16;

/// Operating class and channel number parsed from a DPP URI `C:` component.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DppUriChannel {
    pub operating_class: u8,
    pub channel: u8,
}

/// Parsed zero-copy view of a DPP bootstrapping URI.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DppUri<'a> {
    /// Channels listed in the `C:` component.
    pub channels: [DppUriChannel; MAX_URI_CHANNELS],
    /// Number of valid entries in [`Self::channels`].
    pub channel_count: usize,
    /// Optional 6-octet device MAC address from the `M:` component.
    pub mac: Option<[u8; 6]>,
    /// Optional protocol version from the `V:` component.
    pub version: Option<u8>,
    /// Optional human-readable information string from the `I:` component.
    pub info: Option<&'a str>,
    /// Required base64-encoded public bootstrapping key from the `K:` component.
    pub public_key_b64: &'a str,
}

impl<'a> DppUri<'a> {
    /// Borrow the slice of parsed channel entries.
    pub fn channel_list(&self) -> &[DppUriChannel] {
        self.channels.get(..self.channel_count).unwrap_or(&[])
    }
}

/// Parse a DPP bootstrapping URI (e.g. `DPP:C:81/1,6,11;M:001122334455;I:demo;K:MDkw...;;`).
///
/// Requires the `DPP:` prefix, a `;;` terminator, and a non-empty `K:` component.
/// Unknown single-character components with valid `tag:value` syntax are skipped
/// for forward compatibility with future DPP versions.
pub fn parse_dpp_uri(input: &str) -> Result<DppUri<'_>, DppError> {
    let rest = input.strip_prefix("DPP:").ok_or(DppError::InvalidUri)?;
    let body = rest.strip_suffix(";;").ok_or(DppError::InvalidUri)?;

    let mut channels = [DppUriChannel {
        operating_class: 0,
        channel: 0,
    }; MAX_URI_CHANNELS];
    let mut channel_count = 0usize;
    let mut mac = None;
    let mut version = None;
    let mut info = None;
    let mut public_key_b64 = None;

    for part in body.split(';') {
        if part.is_empty() {
            continue;
        }
        let (tag, value) = part.split_once(':').ok_or(DppError::InvalidUri)?;
        if tag.is_empty() || value.is_empty() {
            return Err(DppError::InvalidUri);
        }
        match tag {
            "C" => {
                parse_channel_list(value, &mut channels, &mut channel_count)?;
            }
            "M" => {
                mac = Some(parse_mac_hex(value)?);
            }
            "V" => {
                let v = value.parse::<u8>().map_err(|_| DppError::InvalidUri)?;
                if v == 0 {
                    return Err(DppError::InvalidUri);
                }
                version = Some(v);
            }
            "I" => {
                info = Some(value);
            }
            "K" => {
                public_key_b64 = Some(value);
            }
            _ => {
                // Ignore unknown forward-compatible tags.
            }
        }
    }

    let public_key_b64 = public_key_b64.ok_or(DppError::InvalidUri)?;

    Ok(DppUri {
        channels,
        channel_count,
        mac,
        version,
        info,
        public_key_b64,
    })
}

fn parse_channel_list(
    value: &str,
    out: &mut [DppUriChannel; MAX_URI_CHANNELS],
    count: &mut usize,
) -> Result<(), DppError> {
    let mut current_op_class: Option<u8> = None;

    for token in value.split(',') {
        if token.is_empty() {
            return Err(DppError::InvalidUri);
        }
        let ch = if let Some((op_str, ch_str)) = token.split_once('/') {
            let op = op_str.parse::<u8>().map_err(|_| DppError::InvalidUri)?;
            let c = ch_str.parse::<u8>().map_err(|_| DppError::InvalidUri)?;
            if op == 0 || c == 0 {
                return Err(DppError::InvalidUri);
            }
            current_op_class = Some(op);
            DppUriChannel {
                operating_class: op,
                channel: c,
            }
        } else {
            let op = current_op_class.ok_or(DppError::InvalidUri)?;
            let c = token.parse::<u8>().map_err(|_| DppError::InvalidUri)?;
            if c == 0 {
                return Err(DppError::InvalidUri);
            }
            DppUriChannel {
                operating_class: op,
                channel: c,
            }
        };

        let slot = out.get_mut(*count).ok_or(DppError::TooManyChannels)?;
        *slot = ch;
        *count = count.checked_add(1).ok_or(DppError::TooManyChannels)?;
    }

    Ok(())
}

fn parse_mac_hex(s: &str) -> Result<[u8; 6], DppError> {
    let bytes = s.as_bytes();
    if bytes.len() != 12 {
        return Err(DppError::InvalidUri);
    }
    let mut mac = [0u8; 6];
    let mut i = 0usize;
    while i < 6 {
        let hi = hex_nibble(bytes.get(i * 2).copied().ok_or(DppError::InvalidUri)?)?;
        let lo = hex_nibble(bytes.get(i * 2 + 1).copied().ok_or(DppError::InvalidUri)?)?;
        let dst = mac.get_mut(i).ok_or(DppError::InvalidUri)?;
        *dst = (hi << 4) | lo;
        i += 1;
    }
    Ok(mac)
}

const fn hex_nibble(b: u8) -> Result<u8, DppError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(DppError::InvalidUri),
    }
}
