//! BLE advertising AD structure walker for OpenDroneID (`AD 0x16`, UUID `0xFFFA` / optional `0xFFFC`).
//!
//! Input slices match the AD payload extracted by `openmac-ble/src/scan.rs`.

use crate::DroneIdError;

pub const AD_TYPE_SERVICE_DATA_16: u8 = 0x16;
pub const ODID_BLE_UUID_PRIMARY: u16 = 0xFFFA;
pub const ODID_BLE_UUID_ALT: u16 = 0xFFFC;
pub const ODID_BLE_APP_CODE: u8 = 0x0D;

/// Borrowed OpenDroneID record extracted from a BLE Service Data AD structure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BleOdidFrame<'a> {
    pub uuid: u16,
    pub app_code: u8,
    pub counter: u8,
    pub payload: &'a [u8],
}

/// Walk BLE AD structures and return the first OpenDroneID frame (`0x16`, UUID `0xFFFA`,
/// or `0xFFFC` when `accept_fffc` is `true`).
///
/// Expected AD body layout: `[uuid_lo, uuid_hi, app_code (0x0D), counter, odid_msg_or_pack...]`.
pub fn parse_ble_ad_odid(ad: &[u8], accept_fffc: bool) -> Result<BleOdidFrame<'_>, DroneIdError> {
    let mut pos = 0usize;
    while pos < ad.len() {
        let len = ad[pos] as usize;
        if len == 0 {
            break;
        }
        let end = pos
            .checked_add(1)
            .and_then(|p| p.checked_add(len))
            .ok_or(DroneIdError::Truncated)?;
        if end > ad.len() {
            return Err(DroneIdError::Truncated);
        }
        let ad_type = ad[pos + 1];
        let body = &ad[pos + 2..end];
        if ad_type == AD_TYPE_SERVICE_DATA_16 && body.len() >= 2 {
            let uuid = u16::from_le_bytes([body[0], body[1]]);
            let uuid_ok = uuid == ODID_BLE_UUID_PRIMARY || (accept_fffc && uuid == ODID_BLE_UUID_ALT);
            if uuid_ok {
                if body.len() < 4 {
                    return Err(DroneIdError::Truncated);
                }
                let app_code = body[2];
                if app_code == ODID_BLE_APP_CODE {
                    return Ok(BleOdidFrame {
                        uuid,
                        app_code,
                        counter: body[3],
                        payload: &body[4..],
                    });
                }
            }
        }
        pos = end;
    }
    Err(DroneIdError::NotFound)
}

/// Convenience wrapper accepting `0xFFFA` only.
#[inline]
pub fn find_ble_odid(ad: &[u8]) -> Result<BleOdidFrame<'_>, DroneIdError> {
    parse_ble_ad_odid(ad, false)
}
