//! Wi-Fi Beacon Vendor IE (`0xDD`, OUI `FA:0B:BC`, type `0x0D`) and NaN SDF Action frame parsers.

use crate::DroneIdError;

pub const WIFI_IE_VENDOR_SPECIFIC: u8 = 0xDD;
pub const ODID_WIFI_OUI: [u8; 3] = [0xFA, 0x0B, 0xBC];
pub const ODID_WIFI_OUI_TYPE: u8 = 0x0D;

pub const WFA_NAN_CATEGORY_PUBLIC: u8 = 0x04;
pub const WFA_NAN_ACTION_VENDOR: u8 = 0x09;
pub const WFA_NAN_OUI: [u8; 3] = [0x50, 0x6F, 0x9A];
pub const WFA_NAN_OUI_TYPE_SDF: u8 = 0x13;
pub const NAN_ATTR_SDA: u8 = 0x03;
pub const ODID_NAN_SERVICE_ID: [u8; 6] = [0x88, 0x69, 0x19, 0x9D, 0x92, 0x09];

/// Borrowed OpenDroneID record extracted from a Wi-Fi Vendor IE or NaN SDF frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WifiOdidFrame<'a> {
    pub counter: u8,
    pub payload: &'a [u8],
}

/// Parse a single 802.11 Vendor-Specific IE carrying ASTM F3411-22a OpenDroneID data.
///
/// Layout: `[0xDD, len, 0xFA, 0x0B, 0xBC, 0x0D, counter, odid_msg_or_pack...]`.
pub fn parse_vendor_ie(ie: &[u8]) -> Result<WifiOdidFrame<'_>, DroneIdError> {
    if ie.len() < 2 {
        return Err(DroneIdError::Truncated);
    }
    if ie[0] != WIFI_IE_VENDOR_SPECIFIC {
        return Err(DroneIdError::NotFound);
    }
    let len = ie[1] as usize;
    if ie.len() < 2 + len {
        return Err(DroneIdError::Truncated);
    }
    if len < 5 {
        return Err(DroneIdError::Truncated);
    }
    let body = &ie[2..2 + len];
    if body[0..3] != ODID_WIFI_OUI || body[3] != ODID_WIFI_OUI_TYPE {
        return Err(DroneIdError::NotFound);
    }
    Ok(WifiOdidFrame {
        counter: body[4],
        payload: &body[5..],
    })
}

/// Walk a sequence of 802.11 Information Elements and return the first OpenDroneID Vendor IE.
pub fn find_vendor_ie_odid(ies: &[u8]) -> Result<WifiOdidFrame<'_>, DroneIdError> {
    let mut pos = 0usize;
    while pos < ies.len() {
        if pos + 2 > ies.len() {
            return Err(DroneIdError::Truncated);
        }
        let id = ies[pos];
        let len = ies[pos + 1] as usize;
        let end = pos
            .checked_add(2)
            .and_then(|p| p.checked_add(len))
            .ok_or(DroneIdError::Truncated)?;
        if end > ies.len() {
            return Err(DroneIdError::Truncated);
        }
        if id == WIFI_IE_VENDOR_SPECIFIC && len >= 5 {
            let body = &ies[pos + 2..end];
            if body[0..3] == ODID_WIFI_OUI && body[3] == ODID_WIFI_OUI_TYPE {
                return Ok(WifiOdidFrame {
                    counter: body[4],
                    payload: &body[5..],
                });
            }
        }
        pos = end;
    }
    Err(DroneIdError::NotFound)
}

/// Parse a Wi-Fi Aware / NAN Service Discovery Frame (SDF) Public Action body.
///
/// Prefix: `[0x04, 0x09, 0x50, 0x6F, 0x9A, 0x13]`, followed by NAN attributes containing
/// Service Descriptor Attribute (`0x03`) with Service ID `88:69:19:9D:92:09`.
pub fn parse_nan_sdf_action(frame: &[u8]) -> Result<WifiOdidFrame<'_>, DroneIdError> {
    if frame.len() < 6 {
        return Err(DroneIdError::Truncated);
    }
    if frame[0] != WFA_NAN_CATEGORY_PUBLIC
        || frame[1] != WFA_NAN_ACTION_VENDOR
        || frame[2..5] != WFA_NAN_OUI
        || frame[5] != WFA_NAN_OUI_TYPE_SDF
    {
        return Err(DroneIdError::NotFound);
    }

    let mut pos = 6usize;
    while pos < frame.len() {
        if pos + 3 > frame.len() {
            return Err(DroneIdError::Truncated);
        }
        let attr_id = frame[pos];
        let attr_len = u16::from_le_bytes([frame[pos + 1], frame[pos + 2]]) as usize;
        let attr_start = pos + 3;
        let attr_end = attr_start
            .checked_add(attr_len)
            .ok_or(DroneIdError::Truncated)?;
        if attr_end > frame.len() {
            return Err(DroneIdError::Truncated);
        }

        if attr_id == NAN_ATTR_SDA {
            let sda = &frame[attr_start..attr_end];
            // Minimum: 6B service_id + 1B inst_id + 1B req_inst_id + 1B svc_ctrl.
            if sda.len() < 9 {
                return Err(DroneIdError::Truncated);
            }
            if sda[0..6] == ODID_NAN_SERVICE_ID {
                let svc_ctrl = sda[8];
                let mut cur = 9usize;

                // Bit 6: binding bitmap present (2 bytes).
                if (svc_ctrl & 0x40) != 0 {
                    cur = cur.checked_add(2).ok_or(DroneIdError::Truncated)?;
                    if cur > sda.len() {
                        return Err(DroneIdError::Truncated);
                    }
                }
                // Bit 2: matching filter present (1B len + bytes).
                if (svc_ctrl & 0x04) != 0 {
                    if cur >= sda.len() {
                        return Err(DroneIdError::Truncated);
                    }
                    let mf_len = sda[cur] as usize;
                    cur = cur
                        .checked_add(1)
                        .and_then(|p| p.checked_add(mf_len))
                        .ok_or(DroneIdError::Truncated)?;
                    if cur > sda.len() {
                        return Err(DroneIdError::Truncated);
                    }
                }
                // Bit 3: service response filter present (1B len + bytes).
                if (svc_ctrl & 0x08) != 0 {
                    if cur >= sda.len() {
                        return Err(DroneIdError::Truncated);
                    }
                    let srf_len = sda[cur] as usize;
                    cur = cur
                        .checked_add(1)
                        .and_then(|p| p.checked_add(srf_len))
                        .ok_or(DroneIdError::Truncated)?;
                    if cur > sda.len() {
                        return Err(DroneIdError::Truncated);
                    }
                }
                // Bit 4: service info present (1B len + [counter, payload...]).
                if (svc_ctrl & 0x10) == 0 {
                    return Err(DroneIdError::NotFound);
                }
                if cur >= sda.len() {
                    return Err(DroneIdError::Truncated);
                }
                let info_len = sda[cur] as usize;
                let info_start = cur + 1;
                let info_end = info_start
                    .checked_add(info_len)
                    .ok_or(DroneIdError::Truncated)?;
                if info_end > sda.len() || info_len < 1 {
                    return Err(DroneIdError::Truncated);
                }
                return Ok(WifiOdidFrame {
                    counter: sda[info_start],
                    payload: &sda[info_start + 1..info_end],
                });
            }
        }
        pos = attr_end;
    }

    Err(DroneIdError::NotFound)
}
