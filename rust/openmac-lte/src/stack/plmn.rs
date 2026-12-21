//! 3GPP PLMN (MCC/MNC) to operator directory and zero-heap label formatting.
//!
//! Covers major Australian, New Zealand, North American, European, Asian, and
//! 3GPP/lab test networks. All lookups and formatting run `#![no_std]` with zero
//! heap allocations.

use crate::stack::traits::PlmnId;

/// Metadata for a known mobile network operator identified by MCC/MNC.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OperatorInfo {
    /// Three decimal digits (`0..=9`) for Mobile Country Code.
    pub mcc: [u8; 3],
    /// Decimal digits (`0..=9`) for Mobile Network Code (`mnc[2]` unused if `mnc_len == 2`).
    pub mnc: [u8; 3],
    /// Number of MNC digits (`2` or `3`).
    pub mnc_len: u8,
    /// Human-readable carrier or test network name.
    pub name: &'static str,
    /// ISO 3166-1 alpha-2 country code, or `"3GPP"` / `"LAB"` for test networks.
    pub country: &'static str,
}

const fn op2(mcc: [u8; 3], mnc: [u8; 2], name: &'static str, country: &'static str) -> OperatorInfo {
    OperatorInfo {
        mcc,
        mnc: [mnc[0], mnc[1], 0],
        mnc_len: 2,
        name,
        country,
    }
}

const fn op3(mcc: [u8; 3], mnc: [u8; 3], name: &'static str, country: &'static str) -> OperatorInfo {
    OperatorInfo {
        mcc,
        mnc,
        mnc_len: 3,
        name,
        country,
    }
}

/// Static PLMN directory table.
pub const OPERATOR_TABLE: &[OperatorInfo] = &[
    // Australia (MCC 505)
    op2([5, 0, 5], [0, 1], "Telstra", "AU"),
    op2([5, 0, 5], [0, 2], "Optus", "AU"),
    op2([5, 0, 5], [0, 3], "Vodafone", "AU"),
    op2([5, 0, 5], [0, 6], "Hutchison", "AU"),
    op2([5, 0, 5], [1, 4], "AAPT", "AU"),
    op2([5, 0, 5], [7, 1], "Telstra", "AU"),
    op2([5, 0, 5], [7, 2], "Telstra", "AU"),
    op2([5, 0, 5], [9, 0], "Optus", "AU"),
    // New Zealand (MCC 530)
    op2([5, 3, 0], [0, 1], "One NZ", "NZ"),
    op2([5, 3, 0], [0, 5], "Spark", "NZ"),
    op2([5, 3, 0], [2, 4], "2degrees", "NZ"),
    // United States (MCC 310, 311, 313)
    op3([3, 1, 0], [2, 6, 0], "T-Mobile", "US"),
    op3([3, 1, 0], [4, 1, 0], "AT&T", "US"),
    op3([3, 1, 1], [4, 8, 0], "Verizon", "US"),
    op3([3, 1, 3], [1, 0, 0], "FirstNet", "US"),
    // United Kingdom (MCC 234)
    op2([2, 3, 4], [1, 0], "O2", "GB"),
    op2([2, 3, 4], [1, 5], "Vodafone", "GB"),
    op2([2, 3, 4], [2, 0], "Three", "GB"),
    op2([2, 3, 4], [3, 0], "EE", "GB"),
    op2([2, 3, 4], [3, 3], "EE", "GB"),
    // Canada (MCC 302)
    op3([3, 0, 2], [2, 2, 0], "Telus", "CA"),
    op3([3, 0, 2], [4, 9, 0], "Freedom Mobile", "CA"),
    op3([3, 0, 2], [6, 1, 0], "Bell", "CA"),
    op3([3, 0, 2], [7, 2, 0], "Rogers", "CA"),
    // Germany (MCC 262)
    op2([2, 6, 2], [0, 1], "Telekom", "DE"),
    op2([2, 6, 2], [0, 2], "Vodafone", "DE"),
    op2([2, 6, 2], [0, 3], "O2", "DE"),
    op2([2, 6, 2], [0, 7], "O2", "DE"),
    // France (MCC 208)
    op2([2, 0, 8], [0, 1], "Orange", "FR"),
    op2([2, 0, 8], [1, 0], "SFR", "FR"),
    op2([2, 0, 8], [1, 5], "Free Mobile", "FR"),
    op2([2, 0, 8], [2, 0], "Bouygues Telecom", "FR"),
    // Japan (MCC 440)
    op2([4, 4, 0], [1, 0], "NTT Docomo", "JP"),
    op2([4, 4, 0], [1, 1], "Rakuten Mobile", "JP"),
    op2([4, 4, 0], [2, 0], "SoftBank", "JP"),
    op2([4, 4, 0], [5, 0], "KDDI au", "JP"),
    op2([4, 4, 0], [5, 1], "KDDI au", "JP"),
    // Singapore (MCC 525)
    op2([5, 2, 5], [0, 1], "Singtel", "SG"),
    op2([5, 2, 5], [0, 3], "M1", "SG"),
    op2([5, 2, 5], [0, 5], "StarHub", "SG"),
    op2([5, 2, 5], [1, 0], "Simba", "SG"),
    // 3GPP & Lab networks
    op2([0, 0, 1], [0, 1], "Test (3GPP/srsRAN)", "3GPP"),
    op3([0, 0, 1], [0, 0, 1], "Test (3GPP)", "3GPP"),
    op2([9, 9, 9], [7, 0], "Open5GS Lab", "LAB"),
    op2([9, 9, 9], [9, 9], "Private Lab", "LAB"),
];

/// Looks up carrier metadata for `plmn` in the static operator directory.
pub fn lookup_operator(plmn: &PlmnId) -> Option<OperatorInfo> {
    if plmn.mnc_len != 2 && plmn.mnc_len != 3 {
        return None;
    }
    let mut i = 0usize;
    while i < OPERATOR_TABLE.len() {
        let entry = &OPERATOR_TABLE[i];
        if entry.mcc == plmn.mcc && entry.mnc_len == plmn.mnc_len {
            let mnc_match = if plmn.mnc_len == 2 {
                entry.mnc[0] == plmn.mnc[0] && entry.mnc[1] == plmn.mnc[1]
            } else {
                entry.mnc == plmn.mnc
            };
            if mnc_match {
                return Some(*entry);
            }
        }
        i += 1;
    }
    None
}

fn push_bytes(out: &mut [u8], pos: &mut usize, src: &[u8]) {
    let avail = out.len().saturating_sub(*pos);
    let n = src.len().min(avail);
    out[*pos..*pos + n].copy_from_slice(&src[..n]);
    *pos += n;
}

fn push_digit(out: &mut [u8], pos: &mut usize, d: u8) {
    if *pos < out.len() {
        out[*pos] = if d <= 9 { b'0' + d } else { b'?' };
        *pos += 1;
    }
}

/// Formats `plmn` into `out` as `"505-01 (Telstra, AU)"` when known or `"505-99"` when unknown.
///
/// Never allocates and truncates cleanly if `out` is smaller than the formatted label.
/// Returns the number of bytes written.
pub fn format_plmn_label(plmn: &PlmnId, out: &mut [u8]) -> usize {
    let mut pos = 0usize;
    for &d in &plmn.mcc {
        push_digit(out, &mut pos, d);
    }
    push_bytes(out, &mut pos, b"-");
    let mnc_len = (plmn.mnc_len as usize).min(3);
    for i in 0..mnc_len {
        push_digit(out, &mut pos, plmn.mnc[i]);
    }
    if let Some(info) = lookup_operator(plmn) {
        push_bytes(out, &mut pos, b" (");
        push_bytes(out, &mut pos, info.name.as_bytes());
        push_bytes(out, &mut pos, b", ");
        push_bytes(out, &mut pos, info.country.as_bytes());
        push_bytes(out, &mut pos, b")");
    }
    pos
}
