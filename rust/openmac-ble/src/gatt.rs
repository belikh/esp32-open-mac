//! Pure-Rust `#![no_std]` BLE L2CAP (CID `0x0004`) + ATT + GATT Server.
//!
//! Fixed ATT MTU = 23 bytes so every ATT response plus 4-byte L2CAP header fits
//! inside a single 27-byte BLE 1M Data Channel PDU (`LLID = 2`) with zero TX
//! fragmentation.

use core::cell::UnsafeCell;
use core::ffi::c_char;
use core::sync::atomic::{AtomicU32, Ordering};

use openmac_idf_sys::rtos::Spinlock;

pub const ATT_MTU: usize = 23;
pub const L2CAP_CID_ATT: u16 = 0x0004;
pub const L2CAP_CID_LE_SIGNALING: u16 = 0x0005;

// ATT Opcodes
pub const ATT_ERROR_RSP: u8 = 0x01;
pub const ATT_EXCHANGE_MTU_REQ: u8 = 0x02;
pub const ATT_EXCHANGE_MTU_RSP: u8 = 0x03;
pub const ATT_FIND_INFO_REQ: u8 = 0x04;
pub const ATT_FIND_INFO_RSP: u8 = 0x05;
pub const ATT_FIND_BY_TYPE_VALUE_REQ: u8 = 0x06;
pub const ATT_FIND_BY_TYPE_VALUE_RSP: u8 = 0x07;
pub const ATT_READ_BY_TYPE_REQ: u8 = 0x08;
pub const ATT_READ_BY_TYPE_RSP: u8 = 0x09;
pub const ATT_READ_REQ: u8 = 0x0a;
pub const ATT_READ_RSP: u8 = 0x0b;
pub const ATT_READ_BLOB_REQ: u8 = 0x0c;
pub const ATT_READ_BLOB_RSP: u8 = 0x0d;
pub const ATT_READ_BY_GROUP_TYPE_REQ: u8 = 0x10;
pub const ATT_READ_BY_GROUP_TYPE_RSP: u8 = 0x11;
pub const ATT_WRITE_REQ: u8 = 0x12;
pub const ATT_WRITE_RSP: u8 = 0x13;
pub const ATT_HANDLE_VALUE_NTF: u8 = 0x1b;
pub const ATT_WRITE_CMD: u8 = 0x52;

// ATT Error Codes
pub const ATT_ERR_INVALID_HANDLE: u8 = 0x01;
pub const ATT_ERR_WRITE_NOT_PERMITTED: u8 = 0x03;
pub const ATT_ERR_INVALID_PDU: u8 = 0x04;
pub const ATT_ERR_REQUEST_NOT_SUPPORTED: u8 = 0x06;
pub const ATT_ERR_INVALID_OFFSET: u8 = 0x07;
pub const ATT_ERR_ATTRIBUTE_NOT_FOUND: u8 = 0x0a;
pub const ATT_ERR_INVALID_ATTR_VAL_LEN: u8 = 0x0d;
pub const ATT_ERR_UNSUPPORTED_GROUP_TYPE: u8 = 0x10;

// GATT Handles
pub const HANDLE_GAP_SVC: u16 = 0x0001;
pub const HANDLE_GAP_NAME_DECL: u16 = 0x0002;
pub const HANDLE_GAP_NAME_VAL: u16 = 0x0003;
pub const HANDLE_GAP_APP_DECL: u16 = 0x0004;
pub const HANDLE_GAP_APP_VAL: u16 = 0x0005;
pub const HANDLE_GATT_SVC: u16 = 0x0006;
pub const HANDLE_OPENMAC_SVC: u16 = 0x0007;
pub const HANDLE_TEL_DECL: u16 = 0x0008;
pub const HANDLE_TEL_VAL: u16 = 0x0009;
pub const HANDLE_TEL_CCCD: u16 = 0x000a;
pub const HANDLE_CTL_DECL: u16 = 0x000b;
pub const HANDLE_CTL_VAL: u16 = 0x000c;
pub const HANDLE_MAX: u16 = 0x000c;

/// Custom OpenMAC Service UUID: `4f50454e-4d41-4300-0001-000000000001` (little-endian wire order).
pub const OPENMAC_SVC_UUID: [u8; 16] = [
    0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x43, 0x41, 0x4d, 0x4e, 0x45, 0x50, 0x4f,
];
/// Custom OpenMAC Telemetry Characteristic UUID: `4f50454e-4d41-4300-0002-000000000001`.
pub const OPENMAC_TEL_UUID: [u8; 16] = [
    0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x43, 0x41, 0x4d, 0x4e, 0x45, 0x50, 0x4f,
];
/// Custom OpenMAC Control/Echo Characteristic UUID: `4f50454e-4d41-4300-0003-000000000001`.
pub const OPENMAC_CTL_UUID: [u8; 16] = [
    0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x43, 0x41, 0x4d, 0x4e, 0x45, 0x50, 0x4f,
];

#[derive(Clone, Copy, PartialEq, Eq)]
enum AttrUuid {
    U16(u16),
    U128([u8; 16]),
}

impl AttrUuid {
    fn matches_slice(&self, raw: &[u8]) -> bool {
        match (self, raw.len()) {
            (AttrUuid::U16(v), 2) => u16::from_le_bytes([raw[0], raw[1]]) == *v,
            (AttrUuid::U128(v), 16) => v == raw,
            _ => false,
        }
    }
}

pub struct GattServer {
    device_name: [u8; 22],
    device_name_len: usize,
    telemetry: [u8; 20],
    telemetry_len: usize,
    control: [u8; 20],
    control_len: usize,
    cccd_tel: u16,
    // L2CAP RX reassembly buffer
    rx_buf: [u8; 64],
    rx_len: usize,
    rx_expected: usize,
    rx_cid: u16,
}

impl GattServer {
    pub const fn new() -> Self {
        let mut device_name = [0u8; 22];
        let def_name = b"OpenMAC-BLE";
        let mut i = 0;
        while i < def_name.len() {
            device_name[i] = def_name[i];
            i += 1;
        }

        let mut telemetry = [0u8; 20];
        let def_tel = b"OpenMAC-S3 rust-ble";
        i = 0;
        while i < def_tel.len() {
            telemetry[i] = def_tel[i];
            i += 1;
        }

        let mut control = [0u8; 20];
        let def_ctl = b"ready";
        i = 0;
        while i < def_ctl.len() {
            control[i] = def_ctl[i];
            i += 1;
        }

        Self {
            device_name,
            device_name_len: def_name.len(),
            telemetry,
            telemetry_len: def_tel.len(),
            control,
            control_len: def_ctl.len(),
            cccd_tel: 0,
            rx_buf: [0u8; 64],
            rx_len: 0,
            rx_expected: 0,
            rx_cid: 0,
        }
    }

    pub fn set_device_name(&mut self, name: &[u8]) {
        let n = name.len().min(self.device_name.len());
        self.device_name[..n].copy_from_slice(&name[..n]);
        self.device_name_len = n;
    }

    pub fn set_telemetry(&mut self, data: &[u8]) {
        let n = data.len().min(self.telemetry.len());
        self.telemetry[..n].copy_from_slice(&data[..n]);
        self.telemetry_len = n;
    }

    pub fn reset_connection(&mut self) {
        self.cccd_tel = 0;
        self.rx_len = 0;
        self.rx_expected = 0;
        self.rx_cid = 0;
    }

    pub fn notify_enabled(&self) -> bool {
        (self.cccd_tel & 0x0001) != 0
    }

    pub fn control_value(&self) -> &[u8] {
        &self.control[..self.control_len]
    }

    /// Build an L2CAP-framed ATT Handle Value Notification (`0x1B`) if subscribed.
    pub fn build_notification(&self, handle: u16, data: &[u8], out_l2cap: &mut [u8; 27]) -> usize {
        if !self.notify_enabled() {
            return 0;
        }
        let n = data.len().min(ATT_MTU - 3); // max 20 bytes
        let mut att = [0u8; ATT_MTU];
        att[0] = ATT_HANDLE_VALUE_NTF;
        att[1..3].copy_from_slice(&handle.to_le_bytes());
        att[3..3 + n].copy_from_slice(&data[..n]);
        Self::wrap_l2cap(&att[..3 + n], out_l2cap)
    }

    fn wrap_l2cap_cid(cid: u16, payload: &[u8], out_l2cap: &mut [u8; 27]) -> usize {
        let len = payload.len().min(ATT_MTU);
        out_l2cap[0..2].copy_from_slice(&(len as u16).to_le_bytes());
        out_l2cap[2..4].copy_from_slice(&cid.to_le_bytes());
        out_l2cap[4..4 + len].copy_from_slice(&payload[..len]);
        4 + len
    }

    fn wrap_l2cap(att: &[u8], out_l2cap: &mut [u8; 27]) -> usize {
        Self::wrap_l2cap_cid(L2CAP_CID_ATT, att, out_l2cap)
    }

    fn write_error(req_op: u8, handle: u16, code: u8, out_l2cap: &mut [u8; 27]) -> usize {
        let att = [
            ATT_ERROR_RSP,
            req_op,
            (handle & 0xff) as u8,
            (handle >> 8) as u8,
            code,
        ];
        Self::wrap_l2cap(&att, out_l2cap)
    }

    fn attr_type(handle: u16) -> Option<AttrUuid> {
        match handle {
            HANDLE_GAP_SVC | HANDLE_GATT_SVC | HANDLE_OPENMAC_SVC => Some(AttrUuid::U16(0x2800)),
            HANDLE_GAP_NAME_DECL
            | HANDLE_GAP_APP_DECL
            | HANDLE_TEL_DECL
            | HANDLE_CTL_DECL => Some(AttrUuid::U16(0x2803)),
            HANDLE_GAP_NAME_VAL => Some(AttrUuid::U16(0x2a00)),
            HANDLE_GAP_APP_VAL => Some(AttrUuid::U16(0x2a01)),
            HANDLE_TEL_VAL => Some(AttrUuid::U128(OPENMAC_TEL_UUID)),
            HANDLE_TEL_CCCD => Some(AttrUuid::U16(0x2902)),
            HANDLE_CTL_VAL => Some(AttrUuid::U128(OPENMAC_CTL_UUID)),
            _ => None,
        }
    }

    fn read_attr_value(&self, handle: u16, out: &mut [u8; 24]) -> Option<usize> {
        match handle {
            HANDLE_GAP_SVC => {
                out[0..2].copy_from_slice(&0x1800u16.to_le_bytes());
                Some(2)
            }
            HANDLE_GAP_NAME_DECL => {
                out[0] = 0x02; // Read
                out[1..3].copy_from_slice(&HANDLE_GAP_NAME_VAL.to_le_bytes());
                out[3..5].copy_from_slice(&0x2a00u16.to_le_bytes());
                Some(5)
            }
            HANDLE_GAP_NAME_VAL => {
                let n = self.device_name_len;
                out[..n].copy_from_slice(&self.device_name[..n]);
                Some(n)
            }
            HANDLE_GAP_APP_DECL => {
                out[0] = 0x02; // Read
                out[1..3].copy_from_slice(&HANDLE_GAP_APP_VAL.to_le_bytes());
                out[3..5].copy_from_slice(&0x2a01u16.to_le_bytes());
                Some(5)
            }
            HANDLE_GAP_APP_VAL => {
                out[0] = 0x00;
                out[1] = 0x00;
                Some(2)
            }
            HANDLE_GATT_SVC => {
                out[0..2].copy_from_slice(&0x1801u16.to_le_bytes());
                Some(2)
            }
            HANDLE_OPENMAC_SVC => {
                out[0..16].copy_from_slice(&OPENMAC_SVC_UUID);
                Some(16)
            }
            HANDLE_TEL_DECL => {
                out[0] = 0x12; // Read | Notify
                out[1..3].copy_from_slice(&HANDLE_TEL_VAL.to_le_bytes());
                out[3..19].copy_from_slice(&OPENMAC_TEL_UUID);
                Some(19)
            }
            HANDLE_TEL_VAL => {
                let n = self.telemetry_len;
                out[..n].copy_from_slice(&self.telemetry[..n]);
                Some(n)
            }
            HANDLE_TEL_CCCD => {
                out[0..2].copy_from_slice(&self.cccd_tel.to_le_bytes());
                Some(2)
            }
            HANDLE_CTL_DECL => {
                out[0] = 0x0e; // Read | WriteNoRsp | Write
                out[1..3].copy_from_slice(&HANDLE_CTL_VAL.to_le_bytes());
                out[3..19].copy_from_slice(&OPENMAC_CTL_UUID);
                Some(19)
            }
            HANDLE_CTL_VAL => {
                let n = self.control_len;
                out[..n].copy_from_slice(&self.control[..n]);
                Some(n)
            }
            _ => None,
        }
    }

    fn service_group_end(handle: u16) -> Option<u16> {
        match handle {
            HANDLE_GAP_SVC => Some(HANDLE_GAP_APP_VAL),
            HANDLE_GATT_SVC => Some(HANDLE_GATT_SVC),
            HANDLE_OPENMAC_SVC => Some(HANDLE_CTL_VAL),
            _ => None,
        }
    }

    /// Feed a received BLE Data Channel ACL PDU (`llid` 2 = Start, 1 = Continuation).
    /// Returns `(rsp_len, ntf_len)` written into `out_l2cap` and `out_ntf`.
    pub fn handle_acl_pdu(
        &mut self,
        llid: u8,
        payload: &[u8],
        out_l2cap: &mut [u8; 27],
        out_ntf: &mut [u8; 27],
    ) -> (usize, usize) {
        if llid == 2 {
            if payload.len() < 4 {
                self.rx_expected = 0;
                self.rx_len = 0;
                return (0, 0);
            }
            let l2_len = u16::from_le_bytes([payload[0], payload[1]]) as usize;
            let l2_cid = u16::from_le_bytes([payload[2], payload[3]]);
            if l2_len == 0 || l2_len > self.rx_buf.len() {
                self.rx_expected = 0;
                self.rx_len = 0;
                return (0, 0);
            }
            let frag = &payload[4..];
            let copy = frag.len().min(l2_len);
            self.rx_buf[..copy].copy_from_slice(&frag[..copy]);
            self.rx_len = copy;
            self.rx_expected = l2_len;
            self.rx_cid = l2_cid;
        } else if llid == 1 {
            if self.rx_expected == 0 {
                return (0, 0);
            }
            let rem = self.rx_expected.saturating_sub(self.rx_len);
            let copy = payload.len().min(rem);
            self.rx_buf[self.rx_len..self.rx_len + copy].copy_from_slice(&payload[..copy]);
            self.rx_len += copy;
        } else {
            return (0, 0);
        }

        if self.rx_len < self.rx_expected {
            return (0, 0);
        }

        let total = self.rx_expected;
        let cid = self.rx_cid;
        self.rx_expected = 0;
        self.rx_len = 0;

        if cid == L2CAP_CID_LE_SIGNALING {
            if total >= 4
                && matches!(
                    self.rx_buf[0],
                    0x02 | 0x04 | 0x06 | 0x08 | 0x0a | 0x12 | 0x14 | 0x17
                )
            {
                let rej = [0x01, self.rx_buf[1], 0x02, 0x00, 0x00, 0x00];
                return (
                    Self::wrap_l2cap_cid(L2CAP_CID_LE_SIGNALING, &rej, out_l2cap),
                    0,
                );
            }
            return (0, 0);
        }

        if cid != L2CAP_CID_ATT {
            return (0, 0);
        }

        let mut pdu = [0u8; 64];
        pdu[..total].copy_from_slice(&self.rx_buf[..total]);
        self.handle_att_pdu(&pdu[..total], out_l2cap, out_ntf)
    }

    fn handle_att_pdu(
        &mut self,
        pdu: &[u8],
        out_l2cap: &mut [u8; 27],
        out_ntf: &mut [u8; 27],
    ) -> (usize, usize) {
        if pdu.is_empty() {
            return (0, 0);
        }
        let op = pdu[0];
        match op {
            ATT_EXCHANGE_MTU_REQ => {
                if pdu.len() < 3 {
                    return (Self::write_error(op, 0, ATT_ERR_INVALID_PDU, out_l2cap), 0);
                }
                let att = [ATT_EXCHANGE_MTU_RSP, (ATT_MTU & 0xff) as u8, (ATT_MTU >> 8) as u8];
                (Self::wrap_l2cap(&att, out_l2cap), 0)
            }

            ATT_READ_BY_GROUP_TYPE_REQ => {
                if pdu.len() < 7 {
                    return (Self::write_error(op, 0, ATT_ERR_INVALID_PDU, out_l2cap), 0);
                }
                let start = u16::from_le_bytes([pdu[1], pdu[2]]);
                let end = u16::from_le_bytes([pdu[3], pdu[4]]);
                let uuid_raw = &pdu[5..];
                if start == 0 || start > end {
                    return (
                        Self::write_error(op, start, ATT_ERR_INVALID_HANDLE, out_l2cap),
                        0,
                    );
                }
                if uuid_raw.len() != 2 && uuid_raw.len() != 16 {
                    return (
                        Self::write_error(op, start, ATT_ERR_INVALID_PDU, out_l2cap),
                        0,
                    );
                }
                if uuid_raw.len() == 2 {
                    let group_uuid = u16::from_le_bytes([uuid_raw[0], uuid_raw[1]]);
                    if group_uuid == 0x2801 {
                        // Secondary Service is a valid grouping type; we expose none.
                        return (
                            Self::write_error(op, start, ATT_ERR_ATTRIBUTE_NOT_FOUND, out_l2cap),
                            0,
                        );
                    }
                    if group_uuid != 0x2800 {
                        return (
                            Self::write_error(op, start, ATT_ERR_UNSUPPORTED_GROUP_TYPE, out_l2cap),
                            0,
                        );
                    }
                } else {
                    return (
                        Self::write_error(op, start, ATT_ERR_UNSUPPORTED_GROUP_TYPE, out_l2cap),
                        0,
                    );
                }

                let mut att = [0u8; ATT_MTU];
                att[0] = ATT_READ_BY_GROUP_TYPE_RSP;
                let mut pos = 2usize;
                let mut entry_len = 0usize;
                let mut val = [0u8; 24];

                let hi = end.min(HANDLE_MAX);
                for h in start..=hi {
                    let Some(end_h) = Self::service_group_end(h) else {
                        continue;
                    };
                    let Some(vlen) = self.read_attr_value(h, &mut val) else {
                        continue;
                    };
                    let elen = 4 + vlen;
                    if entry_len == 0 {
                        entry_len = elen;
                        att[1] = elen as u8;
                    } else if elen != entry_len {
                        break;
                    }
                    if pos + elen > ATT_MTU {
                        break;
                    }
                    att[pos..pos + 2].copy_from_slice(&h.to_le_bytes());
                    att[pos + 2..pos + 4].copy_from_slice(&end_h.to_le_bytes());
                    att[pos + 4..pos + 4 + vlen].copy_from_slice(&val[..vlen]);
                    pos += elen;
                }

                if pos == 2 {
                    (
                        Self::write_error(op, start, ATT_ERR_ATTRIBUTE_NOT_FOUND, out_l2cap),
                        0,
                    )
                } else {
                    (Self::wrap_l2cap(&att[..pos], out_l2cap), 0)
                }
            }

            ATT_READ_BY_TYPE_REQ => {
                if pdu.len() < 7 {
                    return (Self::write_error(op, 0, ATT_ERR_INVALID_PDU, out_l2cap), 0);
                }
                let start = u16::from_le_bytes([pdu[1], pdu[2]]);
                let end = u16::from_le_bytes([pdu[3], pdu[4]]);
                let uuid_raw = &pdu[5..];
                if start == 0 || start > end {
                    return (
                        Self::write_error(op, start, ATT_ERR_INVALID_HANDLE, out_l2cap),
                        0,
                    );
                }

                let mut att = [0u8; ATT_MTU];
                att[0] = ATT_READ_BY_TYPE_RSP;
                let mut pos = 2usize;
                let mut entry_len = 0usize;
                let mut val = [0u8; 24];

                let hi = end.min(HANDLE_MAX);
                for h in start..=hi {
                    let Some(atype) = Self::attr_type(h) else {
                        continue;
                    };
                    if !atype.matches_slice(uuid_raw) {
                        continue;
                    }
                    let Some(vlen) = self.read_attr_value(h, &mut val) else {
                        continue;
                    };
                    let vcopy = vlen.min(ATT_MTU - 4);
                    let elen = 2 + vcopy;
                    if entry_len == 0 {
                        entry_len = elen;
                        att[1] = elen as u8;
                    } else if elen != entry_len {
                        break;
                    }
                    if pos + elen > ATT_MTU {
                        break;
                    }
                    att[pos..pos + 2].copy_from_slice(&h.to_le_bytes());
                    att[pos + 2..pos + 2 + vcopy].copy_from_slice(&val[..vcopy]);
                    pos += elen;
                }

                if pos == 2 {
                    (
                        Self::write_error(op, start, ATT_ERR_ATTRIBUTE_NOT_FOUND, out_l2cap),
                        0,
                    )
                } else {
                    (Self::wrap_l2cap(&att[..pos], out_l2cap), 0)
                }
            }

            ATT_FIND_INFO_REQ => {
                if pdu.len() < 5 {
                    return (Self::write_error(op, 0, ATT_ERR_INVALID_PDU, out_l2cap), 0);
                }
                let start = u16::from_le_bytes([pdu[1], pdu[2]]);
                let end = u16::from_le_bytes([pdu[3], pdu[4]]);
                if start == 0 || start > end {
                    return (
                        Self::write_error(op, start, ATT_ERR_INVALID_HANDLE, out_l2cap),
                        0,
                    );
                }

                let mut att = [0u8; ATT_MTU];
                att[0] = ATT_FIND_INFO_RSP;
                let mut pos = 2usize;
                let mut fmt = 0u8;

                let hi = end.min(HANDLE_MAX);
                for h in start..=hi {
                    let Some(atype) = Self::attr_type(h) else {
                        continue;
                    };
                    match atype {
                        AttrUuid::U16(u) => {
                            if fmt == 0 {
                                fmt = 0x01;
                                att[1] = fmt;
                            } else if fmt != 0x01 {
                                break;
                            }
                            if pos + 4 > ATT_MTU {
                                break;
                            }
                            att[pos..pos + 2].copy_from_slice(&h.to_le_bytes());
                            att[pos + 2..pos + 4].copy_from_slice(&u.to_le_bytes());
                            pos += 4;
                        }
                        AttrUuid::U128(u) => {
                            if fmt == 0 {
                                fmt = 0x02;
                                att[1] = fmt;
                            } else if fmt != 0x02 {
                                break;
                            }
                            if pos + 18 > ATT_MTU {
                                break;
                            }
                            att[pos..pos + 2].copy_from_slice(&h.to_le_bytes());
                            att[pos + 2..pos + 18].copy_from_slice(&u);
                            pos += 18;
                        }
                    }
                }

                if pos == 2 {
                    (
                        Self::write_error(op, start, ATT_ERR_ATTRIBUTE_NOT_FOUND, out_l2cap),
                        0,
                    )
                } else {
                    (Self::wrap_l2cap(&att[..pos], out_l2cap), 0)
                }
            }

            ATT_FIND_BY_TYPE_VALUE_REQ => {
                if pdu.len() < 7 {
                    return (Self::write_error(op, 0, ATT_ERR_INVALID_PDU, out_l2cap), 0);
                }
                let start = u16::from_le_bytes([pdu[1], pdu[2]]);
                let end = u16::from_le_bytes([pdu[3], pdu[4]]);
                let target_type = u16::from_le_bytes([pdu[5], pdu[6]]);
                let target_val = &pdu[7..];
                if start == 0 || start > end {
                    return (
                        Self::write_error(op, start, ATT_ERR_INVALID_HANDLE, out_l2cap),
                        0,
                    );
                }

                let mut att = [0u8; ATT_MTU];
                att[0] = ATT_FIND_BY_TYPE_VALUE_RSP;
                let mut pos = 1usize;
                let mut val = [0u8; 24];

                let hi = end.min(HANDLE_MAX);
                for h in start..=hi {
                    if Self::attr_type(h) != Some(AttrUuid::U16(target_type)) {
                        continue;
                    }
                    let Some(vlen) = self.read_attr_value(h, &mut val) else {
                        continue;
                    };
                    if &val[..vlen] != target_val {
                        continue;
                    }
                    if pos + 4 > ATT_MTU {
                        break;
                    }
                    let group_end = Self::service_group_end(h).unwrap_or(h);
                    att[pos..pos + 2].copy_from_slice(&h.to_le_bytes());
                    att[pos + 2..pos + 4].copy_from_slice(&group_end.to_le_bytes());
                    pos += 4;
                }

                if pos == 1 {
                    (
                        Self::write_error(op, start, ATT_ERR_ATTRIBUTE_NOT_FOUND, out_l2cap),
                        0,
                    )
                } else {
                    (Self::wrap_l2cap(&att[..pos], out_l2cap), 0)
                }
            }

            ATT_READ_REQ => {
                if pdu.len() < 3 {
                    return (Self::write_error(op, 0, ATT_ERR_INVALID_PDU, out_l2cap), 0);
                }
                let handle = u16::from_le_bytes([pdu[1], pdu[2]]);
                let mut val = [0u8; 24];
                let Some(vlen) = self.read_attr_value(handle, &mut val) else {
                    return (
                        Self::write_error(op, handle, ATT_ERR_INVALID_HANDLE, out_l2cap),
                        0,
                    );
                };
                let copy = vlen.min(ATT_MTU - 1);
                let mut att = [0u8; ATT_MTU];
                att[0] = ATT_READ_RSP;
                att[1..1 + copy].copy_from_slice(&val[..copy]);
                (Self::wrap_l2cap(&att[..1 + copy], out_l2cap), 0)
            }

            ATT_READ_BLOB_REQ => {
                if pdu.len() < 5 {
                    return (Self::write_error(op, 0, ATT_ERR_INVALID_PDU, out_l2cap), 0);
                }
                let handle = u16::from_le_bytes([pdu[1], pdu[2]]);
                let offset = u16::from_le_bytes([pdu[3], pdu[4]]) as usize;
                let mut val = [0u8; 24];
                let Some(vlen) = self.read_attr_value(handle, &mut val) else {
                    return (
                        Self::write_error(op, handle, ATT_ERR_INVALID_HANDLE, out_l2cap),
                        0,
                    );
                };
                if offset > vlen {
                    return (
                        Self::write_error(op, handle, ATT_ERR_INVALID_OFFSET, out_l2cap),
                        0,
                    );
                }
                let rem = (vlen - offset).min(ATT_MTU - 1);
                let mut att = [0u8; ATT_MTU];
                att[0] = ATT_READ_BLOB_RSP;
                att[1..1 + rem].copy_from_slice(&val[offset..offset + rem]);
                (Self::wrap_l2cap(&att[..1 + rem], out_l2cap), 0)
            }

            ATT_WRITE_REQ | ATT_WRITE_CMD => {
                if pdu.len() < 3 {
                    let rsp = if op == ATT_WRITE_REQ {
                        Self::write_error(op, 0, ATT_ERR_INVALID_PDU, out_l2cap)
                    } else {
                        0
                    };
                    return (rsp, 0);
                }
                let handle = u16::from_le_bytes([pdu[1], pdu[2]]);
                let data = &pdu[3..];
                let mut ntf_len = 0usize;

                if handle == 0 || handle > HANDLE_MAX {
                    let rsp = if op == ATT_WRITE_REQ {
                        Self::write_error(op, handle, ATT_ERR_INVALID_HANDLE, out_l2cap)
                    } else {
                        0
                    };
                    return (rsp, 0);
                }

                match handle {
                    HANDLE_TEL_CCCD => {
                        if data.len() != 2 {
                            let rsp = if op == ATT_WRITE_REQ {
                                Self::write_error(
                                    op,
                                    handle,
                                    ATT_ERR_INVALID_ATTR_VAL_LEN,
                                    out_l2cap,
                                )
                            } else {
                                0
                            };
                            return (rsp, 0);
                        }
                        let val = u16::from_le_bytes([data[0], data[1]]);
                        // Telemetry supports Notify (0x0001) only; reject Indicate (0x0002) and reserved bits.
                        if (val & !0x0001) != 0 {
                            let rsp = if op == ATT_WRITE_REQ {
                                Self::write_error(
                                    op,
                                    handle,
                                    ATT_ERR_REQUEST_NOT_SUPPORTED,
                                    out_l2cap,
                                )
                            } else {
                                0
                            };
                            return (rsp, 0);
                        }
                        self.cccd_tel = val;
                    }
                    HANDLE_CTL_VAL => {
                        if data.len() > self.control.len() {
                            let rsp = if op == ATT_WRITE_REQ {
                                Self::write_error(
                                    op,
                                    handle,
                                    ATT_ERR_INVALID_ATTR_VAL_LEN,
                                    out_l2cap,
                                )
                            } else {
                                0
                            };
                            return (rsp, 0);
                        }
                        let n = data.len();
                        self.control[..n].copy_from_slice(&data[..n]);
                        self.control_len = n;
                        if self.notify_enabled() {
                            let mut ack = [0u8; 20];
                            ack[..4].copy_from_slice(b"ack:");
                            let an = n.min(16);
                            ack[4..4 + an].copy_from_slice(&data[..an]);
                            ntf_len =
                                self.build_notification(HANDLE_TEL_VAL, &ack[..4 + an], out_ntf);
                        }
                    }
                    _ => {
                        let rsp = if op == ATT_WRITE_REQ {
                            Self::write_error(op, handle, ATT_ERR_WRITE_NOT_PERMITTED, out_l2cap)
                        } else {
                            0
                        };
                        return (rsp, 0);
                    }
                }

                let rsp_len = if op == ATT_WRITE_REQ {
                    Self::wrap_l2cap(&[ATT_WRITE_RSP], out_l2cap)
                } else {
                    0
                };
                (rsp_len, ntf_len)
            }

            _ => (
                Self::write_error(op, 0, ATT_ERR_REQUEST_NOT_SUPPORTED, out_l2cap),
                0,
            ),
        }
    }
}

struct SyncGatt(UnsafeCell<GattServer>);
unsafe impl Sync for SyncGatt {}

static S_GATT_LOCK: Spinlock = Spinlock::new();
static S_GATT: SyncGatt = SyncGatt(UnsafeCell::new(GattServer::new()));
pub(crate) static S_GATT_RX: AtomicU32 = AtomicU32::new(0);
pub(crate) static S_GATT_TX: AtomicU32 = AtomicU32::new(0);

#[allow(dead_code)]
pub(crate) fn gatt_set_device_name(name: &[u8]) {
    S_GATT_LOCK.enter();
    unsafe { (*S_GATT.0.get()).set_device_name(name) };
    S_GATT_LOCK.exit();
}

#[allow(dead_code)]
pub(crate) fn gatt_reset_connection() {
    S_GATT_LOCK.enter();
    unsafe { (*S_GATT.0.get()).reset_connection() };
    S_GATT_LOCK.exit();
}

#[allow(dead_code)]
pub(crate) fn gatt_handle_acl_rx(
    llid: u8,
    payload: &[u8],
    out_l2cap: &mut [u8; 27],
    out_ntf: &mut [u8; 27],
) -> (usize, usize) {
    S_GATT_RX.fetch_add(1, Ordering::Relaxed);
    S_GATT_LOCK.enter();
    let res = unsafe { (*S_GATT.0.get()).handle_acl_pdu(llid, payload, out_l2cap, out_ntf) };
    S_GATT_LOCK.exit();
    res
}

/// Update the Telemetry characteristic value and, if a Central is connected and
/// subscribed to notifications, queue an ATT Handle Value Notification (`0x1B`).
///
/// Returns:
/// - `0` on success (notification enqueued and BLE scheduler woken)
/// - `-1` if disconnected
/// - `-2` if notifications are not enabled on CCCD
/// - `-3` if the TX notification queue is full
#[no_mangle]
pub unsafe extern "C" fn openmac_ble_gatt_notify(text: *const c_char) -> i32 {
    let bytes: &[u8] = if text.is_null() {
        b"ping"
    } else {
        let mut len = 0usize;
        while len < 20 && *text.add(len) != 0 {
            len += 1;
        }
        core::slice::from_raw_parts(text as *const u8, len)
    };

    let mut ntf = [0u8; 27];
    S_GATT_LOCK.enter();
    let srv = &mut *S_GATT.0.get();
    srv.set_telemetry(bytes);
    let enabled = srv.notify_enabled();
    let ntf_len = if enabled {
        srv.build_notification(HANDLE_TEL_VAL, bytes, &mut ntf)
    } else {
        0
    };
    S_GATT_LOCK.exit();

    if !crate::conn::is_connected() {
        return -1;
    }
    if !enabled || ntf_len == 0 {
        return -2;
    }
    if crate::conn::conn_enqueue_notify(&ntf[..ntf_len]) {
        S_GATT_TX.fetch_add(1, Ordering::Relaxed);
        crate::hw::ble_notify_sched_task();
        0
    } else {
        -3
    }
}
