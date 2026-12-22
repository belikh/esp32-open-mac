//! Port of `main/ota_server.c` — pure HTTP/SHA-256 helpers (host + device) and
//! ESP-IDF HTTP A/B OTA & remote CLI server.

use core::ffi::c_char;
use core::ptr;

/* ==========================================================================
 * Pure host-testable HTTP parsing & constant-time comparison helpers
 * ========================================================================== */

#[inline]
unsafe fn c_strlen(s: *const c_char) -> usize {
    let mut len = 0usize;
    while *s.add(len) != 0 {
        len += 1;
    }
    len
}

#[inline]
unsafe fn c_bytes<'a>(s: *const c_char) -> &'a [u8] {
    let len = c_strlen(s);
    core::slice::from_raw_parts(s as *const u8, len)
}

#[inline]
fn ascii_ieq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    for (&ca, &cb) in a.iter().zip(b.iter()) {
        if ca.to_ascii_lowercase() != cb.to_ascii_lowercase() {
            return false;
        }
    }
    true
}

#[inline]
fn hex_nibble(c: u8) -> i32 {
    match c {
        b'0'..=b'9' => (c - b'0') as i32,
        b'a'..=b'f' => 10 + (c - b'a') as i32,
        b'A'..=b'F' => 10 + (c - b'A') as i32,
        _ => -1,
    }
}

#[no_mangle]
pub unsafe extern "C" fn openmac_ota_parse_request_line(
    line: *const c_char,
    method_out: *mut c_char,
    method_cap: usize,
    path_out: *mut c_char,
    path_cap: usize,
) -> bool {
    if line.is_null() || method_out.is_null() || path_out.is_null() || method_cap < 2 || path_cap < 2
    {
        return false;
    }

    let bytes = c_bytes(line);
    let Some(sp1) = bytes.iter().position(|&b| b == b' ') else {
        return false;
    };
    if sp1 == 0 || sp1 >= method_cap {
        return false;
    }
    let method = &bytes[..sp1];
    if !method.iter().all(|&b| b.is_ascii_uppercase()) {
        return false;
    }

    let rest = &bytes[sp1 + 1..];
    let Some(sp2_rel) = rest.iter().position(|&b| b == b' ') else {
        return false;
    };
    if sp2_rel == 0 || rest[0] != b'/' || sp2_rel >= path_cap {
        return false;
    }
    let path = &rest[..sp2_rel];
    if !path.iter().all(|&b| (0x21..=0x7e).contains(&b)) {
        return false;
    }

    let proto = &rest[sp2_rel + 1..];
    if !proto.starts_with(b"HTTP/1.") {
        return false;
    }

    ptr::copy_nonoverlapping(method.as_ptr(), method_out as *mut u8, method.len());
    *method_out.add(method.len()) = 0;
    ptr::copy_nonoverlapping(path.as_ptr(), path_out as *mut u8, path.len());
    *path_out.add(path.len()) = 0;
    true
}

#[no_mangle]
pub unsafe extern "C" fn openmac_ota_find_header(
    headers: *const c_char,
    name: *const c_char,
    val_out: *mut c_char,
    val_cap: usize,
) -> bool {
    if headers.is_null() || name.is_null() || val_out.is_null() || val_cap < 2 {
        return false;
    }
    let name_bytes = c_bytes(name);
    let nlen = name_bytes.len();
    if nlen == 0 {
        return false;
    }

    let mut rem = c_bytes(headers);
    while !rem.is_empty() {
        let (line, next) = match rem.windows(2).position(|w| w == b"\r\n") {
            Some(pos) => (&rem[..pos], Some(&rem[pos + 2..])),
            None => (rem, None),
        };
        if line.is_empty() {
            break;
        }

        if line.len() > nlen && line[nlen] == b':' && ascii_ieq(&line[..nlen], name_bytes) {
            let mut v = &line[nlen + 1..];
            while let Some(&first) = v.first() {
                if first == b' ' || first == b'\t' {
                    v = &v[1..];
                } else {
                    break;
                }
            }
            while let Some(&last) = v.last() {
                if last == b' ' || last == b'\t' {
                    v = &v[..v.len() - 1];
                } else {
                    break;
                }
            }
            if v.len() >= val_cap {
                return false;
            }
            if v.iter().any(|&b| b == b'\r' || b == b'\n') {
                return false;
            }
            ptr::copy_nonoverlapping(v.as_ptr(), val_out as *mut u8, v.len());
            *val_out.add(v.len()) = 0;
            return true;
        }

        match next {
            Some(n) => rem = n,
            None => break,
        }
    }
    false
}

#[no_mangle]
pub unsafe extern "C" fn openmac_ota_parse_hex_sha256(
    hex: *const c_char,
    out: *mut u8,
) -> bool {
    if hex.is_null() || out.is_null() {
        return false;
    }
    let bytes = c_bytes(hex);
    if bytes.len() != 64 {
        return false;
    }
    for i in 0..32 {
        let hi = hex_nibble(bytes[i * 2]);
        let lo = hex_nibble(bytes[i * 2 + 1]);
        if hi < 0 || lo < 0 {
            return false;
        }
        *out.add(i) = ((hi << 4) | lo) as u8;
    }
    true
}

/// Maximum configured-token length that can be compared through the 128-byte
/// stack buffers used by `check_auth_token` (127 characters + NUL terminator).
pub const OTA_TOKEN_MAX_LEN: usize = 127;

/// Authentication policy derived from the configured `CONFIG_OPENMAC_OTA_TOKEN`.
///
/// Operator policy is *warn and keep serving*: an unset token does not disable
/// the server, but the device startup path must log a loud warning whenever the
/// resolved policy is not [`OtaTokenPolicy::RequireToken`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OtaTokenPolicy {
    /// No token configured: the server runs unauthenticated (log ERROR at startup).
    Unset,
    /// A usable token is configured: `X-OTA-Token` must match on protected routes.
    RequireToken,
    /// A token is configured but longer than [`OTA_TOKEN_MAX_LEN`]; comparing it
    /// would silently truncate (two distinct long tokens would share an
    /// effective prefix), so authentication is disabled instead (log ERROR).
    TooLong,
}

/// Classify a configured OTA token into its [`OtaTokenPolicy`].
///
/// Pure and host-testable; the device startup and per-request paths consume
/// the result so the length rule lives in exactly one place.
pub fn openmac_ota_token_policy(token: &str) -> OtaTokenPolicy {
    if token.is_empty() {
        OtaTokenPolicy::Unset
    } else if token.len() > OTA_TOKEN_MAX_LEN {
        OtaTokenPolicy::TooLong
    } else {
        OtaTokenPolicy::RequireToken
    }
}

#[no_mangle]
pub unsafe extern "C" fn openmac_ota_consttime_eq(
    a: *const c_char,
    b: *const c_char,
) -> bool {
    if a.is_null() || b.is_null() {
        return false;
    }
    let ba = c_bytes(a);
    let bb = c_bytes(b);
    let max_len = ba.len().max(bb.len());
    let mut diff: u8 = if ba.len() != bb.len() { 1 } else { 0 };
    for i in 0..max_len {
        let ca = if i < ba.len() { ba[i] } else { 0 };
        let cb = if i < bb.len() { bb[i] } else { 0 };
        diff |= ca ^ cb;
    }
    diff == 0
}

/* ==========================================================================
 * ESP-IDF runtime HTTP A/B OTA & remote CLI server
 * ========================================================================== */

#[cfg(openmac_has_app_bindings)]
pub mod device {
    use super::*;
    use crate::bindings;
    use crate::util::{
        copy_str_to_c, free, get_errno, malloc, pd_ms_to_ticks, printf, snprintf, strcmp, strlen,
        strtoul, SyncCell,
    };
    use core::ffi::{c_int, c_longlong, c_uint, c_ulong, c_void};
    use core::mem;
    use core::sync::atomic::{AtomicBool, Ordering};
    use openmac_idf_sys::rtos::Spinlock;
    use openmac_idf_sys::sdkconfig;

    const TAG: *const c_char = c"ota".as_ptr();
    const OTA_HDR_BUF_SIZE: usize = 1024;
    const OTA_CHUNK_SIZE: usize = 1024;
    const OTA_CMD_MAX_LEN: usize = 159;

    extern "C" {
        static iface_1_mac_addr: [u8; 6];
        fn openmac_csi_is_enabled() -> bool;
        fn aquila_stream_stop() -> bindings::esp_err_t;
        fn openmac_cli_exec_line(line: *const c_char);
    }

    static S_OTA_TASK: SyncCell<bindings::TaskHandle_t> = SyncCell::new(ptr::null_mut());
    static S_IP_UP: AtomicBool = AtomicBool::new(false);
    static S_IP_LOCK: Spinlock = Spinlock::new();
    static S_IP_UP_US: SyncCell<i64> = SyncCell::new(0);
    static S_PENDING_VERIFY: AtomicBool = AtomicBool::new(false);

    fn format_hex(bytes: &[u8], out: &mut [u8]) {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        for (i, &b) in bytes.iter().enumerate() {
            out[i * 2] = HEX[((b >> 4) & 0x0f) as usize];
            out[i * 2 + 1] = HEX[(b & 0x0f) as usize];
        }
        out[bytes.len() * 2] = 0;
    }

    unsafe fn send_http_response(
        fd: c_int,
        status_code: c_int,
        status_text: *const c_char,
        content_type: *const c_char,
        body: *const c_char,
    ) {
        let body_len = if !body.is_null() { strlen(body) } else { 0 };
        let mut hdr = [0 as c_char; 256];
        let n = snprintf(
            hdr.as_mut_ptr(),
            hdr.len(),
            c"HTTP/1.1 %d %s\r\nContent-Type: %s\r\nContent-Length: %u\r\nConnection: close\r\n\r\n"
                .as_ptr(),
            status_code,
            status_text,
            content_type,
            body_len as c_uint,
        );
        if n > 0 {
            let _ = bindings::lwip_send(fd, hdr.as_ptr() as *const c_void, n as usize, 0);
        }
        if body_len > 0 {
            let _ = bindings::lwip_send(fd, body as *const c_void, body_len, 0);
        }
    }

    unsafe fn check_auth_token(headers: *const c_char) -> bool {
        match openmac_ota_token_policy(sdkconfig::CONFIG_OPENMAC_OTA_TOKEN) {
            // Operator policy (warn + keep serving): an unset or unusably long
            // token does not disable the server. `openmac_ota_server_start`
            // logs the loud ERROR warning at startup for both cases.
            OtaTokenPolicy::Unset | OtaTokenPolicy::TooLong => true,
            OtaTokenPolicy::RequireToken => {
                let mut tok = [0 as c_char; 128];
                if !openmac_ota_find_header(
                    headers,
                    c"X-OTA-Token".as_ptr(),
                    tok.as_mut_ptr(),
                    tok.len(),
                ) {
                    return false;
                }
                let mut expected = [0u8; 128];
                let expected_c = copy_str_to_c(sdkconfig::CONFIG_OPENMAC_OTA_TOKEN, &mut expected);
                openmac_ota_consttime_eq(tok.as_ptr(), expected_c)
            }
        }
    }

    #[inline(never)]
    unsafe fn handle_get_status(fd: c_int) {
        let running = bindings::esp_ota_get_running_partition();
        // `esp_app_get_description` may return NULL when the app descriptor
        // component is disabled; fall back to placeholder fields instead of
        // dereferencing.
        let desc = bindings::esp_app_get_description();
        let mut sha_hex = [0u8; 17];
        if !desc.is_null() {
            format_hex(&(&(*desc).app_elf_sha256)[..8], &mut sha_hex);
        }
        let version_p = if !desc.is_null() {
            (*desc).version.as_ptr()
        } else {
            c"unknown".as_ptr()
        };
        let date_p = if !desc.is_null() { (*desc).date.as_ptr() } else { c"unknown".as_ptr() };
        let time_p = if !desc.is_null() { (*desc).time.as_ptr() } else { c"unknown".as_ptr() };

        let mac = *ptr::addr_of!(iface_1_mac_addr);
        let node_id = ((mac[4] as u16) << 8) | (mac[5] as u16);
        let uptime_s = bindings::esp_timer_get_time() / 1_000_000;
        let free_dma = bindings::heap_caps_get_free_size(
            bindings::APP_MALLOC_CAP_DMA | bindings::APP_MALLOC_CAP_INTERNAL,
        ) as c_ulong;

        let part_label = if !running.is_null() {
            (*running).label.as_ptr()
        } else {
            c"unknown".as_ptr()
        };
        let pending_str = if S_PENDING_VERIFY.load(Ordering::Relaxed) {
            c"true".as_ptr()
        } else {
            c"false".as_ptr()
        };
        let csi_str = if openmac_csi_is_enabled() {
            c"true".as_ptr()
        } else {
            c"false".as_ptr()
        };

        let mut ble_st = openmac_ble::OpenmacBleStatus::default();
        openmac_ble::openmac_ble_get_status(&mut ble_st);
        let ble_inited_str = if ble_st.inited {
            c"true".as_ptr()
        } else {
            c"false".as_ptr()
        };
        let ble_adv_str = if ble_st.adv_active {
            c"true".as_ptr()
        } else {
            c"false".as_ptr()
        };
        let ble_scan_str = if ble_st.scan_active {
            c"true".as_ptr()
        } else {
            c"false".as_ptr()
        };
        let ble_conn_str = if ble_st.connected {
            c"true".as_ptr()
        } else {
            c"false".as_ptr()
        };

        let mut body = [0 as c_char; 1024];
        snprintf(
            body.as_mut_ptr(),
            body.len(),
            c"{\"mac\":\"%02x:%02x:%02x:%02x:%02x:%02x\",\"node_id\":\"0x%04x\",\"partition\":\"%s\",\"version\":\"%s\",\"date\":\"%s\",\"time\":\"%s\",\"sha256\":\"%s\",\"pending_verify\":%s,\"uptime_s\":%lld,\"free_dma\":%lu,\"csi_enabled\":%s,\"ota_port\":%d,\"ble_inited\":%s,\"ble_ver\":\"0x%08lx\",\"ble_mac\":\"%02x:%02x:%02x:%02x:%02x:%02x\",\"ble_adv\":%s,\"ble_scan\":%s,\"ble_conn\":%s,\"ble_conn_cnt\":%lu,\"ble_conn_evt\":%lu,\"ble_conn_rx\":%lu,\"ble_conn_tx\":%lu,\"ble_gatt_rx\":%lu,\"ble_gatt_tx\":%lu,\"ble_events\":%lu,\"ble_scan_pkts\":%lu,\"ble_scan_devs\":%lu,\"ble_tx_irq\":%lu,\"ble_rx_irq\":%lu,\"ble_end_irq\":%lu,\"ble_skip_irq\":%lu,\"ble_err_irq\":%lu,\"ble_err_stat\":\"0x%08lx\",\"ble_fsm_err\":\"0x%08lx\"}\n"
                .as_ptr(),
            mac[0] as c_uint,
            mac[1] as c_uint,
            mac[2] as c_uint,
            mac[3] as c_uint,
            mac[4] as c_uint,
            mac[5] as c_uint,
            node_id as c_uint,
            part_label,
            version_p,
            date_p,
            time_p,
            sha_hex.as_ptr() as *const c_char,
            pending_str,
            uptime_s as c_longlong,
            free_dma,
            csi_str,
            sdkconfig::CONFIG_OPENMAC_OTA_PORT as c_int,
            ble_inited_str,
            ble_st.rwble_version as c_ulong,
            ble_st.bd_addr[0] as c_uint,
            ble_st.bd_addr[1] as c_uint,
            ble_st.bd_addr[2] as c_uint,
            ble_st.bd_addr[3] as c_uint,
            ble_st.bd_addr[4] as c_uint,
            ble_st.bd_addr[5] as c_uint,
            ble_adv_str,
            ble_scan_str,
            ble_conn_str,
            ble_st.conn_count as c_ulong,
            ble_st.conn_events as c_ulong,
            ble_st.conn_rx_pkts as c_ulong,
            ble_st.conn_tx_pkts as c_ulong,
            ble_st.gatt_rx as c_ulong,
            ble_st.gatt_tx as c_ulong,
            ble_st.adv_events as c_ulong,
            ble_st.scan_pkts as c_ulong,
            ble_st.scan_devs as c_ulong,
            ble_st.tx_irq as c_ulong,
            ble_st.rx_irq as c_ulong,
            ble_st.end_irq as c_ulong,
            ble_st.skip_irq as c_ulong,
            ble_st.err_irq as c_ulong,
            ble_st.last_err_stat as c_ulong,
            ble_st.last_fsm_err as c_ulong,
        );

        send_http_response(
            fd,
            200,
            c"OK".as_ptr(),
            c"application/json".as_ptr(),
            body.as_ptr(),
        );
    }

    #[inline(never)]
    unsafe fn handle_get_ble_scan(fd: c_int) {
        let mut st = openmac_ble::OpenmacBleStatus::default();
        openmac_ble::openmac_ble_get_status(&mut st);

        let mut entries = [openmac_ble::BleScanEntry::default(); openmac_ble::MAX_SCAN_DEVICES];
        let count = openmac_ble::openmac_ble_scan_snapshot(entries.as_mut_ptr(), entries.len());

        const BUF_LEN: usize = 2048;
        let buf = malloc(BUF_LEN) as *mut c_char;
        if buf.is_null() {
            send_http_response(
                fd,
                500,
                c"Internal Server Error".as_ptr(),
                c"application/json".as_ptr(),
                c"{\"ok\":false,\"error\":\"out of memory\"}\n".as_ptr(),
            );
            return;
        }

        let mut pos: usize = 0;
        let n = snprintf(
            buf.add(pos),
            BUF_LEN - pos,
            c"{\"active\":%s,\"pkts\":%lu,\"devices\":[".as_ptr(),
            if st.scan_active { c"true".as_ptr() } else { c"false".as_ptr() },
            st.scan_pkts as c_ulong,
        );
        if n > 0 {
            pos += (n as usize).min(BUF_LEN - 1 - pos);
        }

        for (i, entry) in entries.iter().take(count).enumerate() {
            let mut safe_name = [0 as c_char; openmac_ble::MAX_SCAN_NAME_LEN * 2 + 1];
            let mut sp = 0usize;
            let nlen = (entry.name_len as usize).min(openmac_ble::MAX_SCAN_NAME_LEN);
            for j in 0..nlen {
                let b = entry.name[j];
                if b == b'"' || b == b'\\' {
                    safe_name[sp] = b'\\' as c_char;
                    sp += 1;
                    safe_name[sp] = b as c_char;
                    sp += 1;
                } else if (0x20..=0x7e).contains(&b) {
                    safe_name[sp] = b as c_char;
                    sp += 1;
                }
            }
            safe_name[sp] = 0;

            let rem = BUF_LEN.saturating_sub(pos);
            if rem < 160 {
                break;
            }
            let w = snprintf(
                buf.add(pos),
                rem,
                c"%s{\"addr\":\"%02x:%02x:%02x:%02x:%02x:%02x\",\"random\":%s,\"pdu\":%u,\"rssi\":%d,\"ch\":%u,\"cnt\":%lu,\"name\":\"%s\"}"
                    .as_ptr(),
                if i > 0 { c",".as_ptr() } else { c"".as_ptr() },
                entry.addr[0] as c_uint,
                entry.addr[1] as c_uint,
                entry.addr[2] as c_uint,
                entry.addr[3] as c_uint,
                entry.addr[4] as c_uint,
                entry.addr[5] as c_uint,
                if entry.addr_random { c"true".as_ptr() } else { c"false".as_ptr() },
                entry.pdu_type as c_uint,
                entry.rssi as c_int,
                entry.channel as c_uint,
                entry.count as c_ulong,
                safe_name.as_ptr(),
            );
            if w > 0 {
                pos += (w as usize).min(rem - 1);
            }
        }

        let rem = BUF_LEN.saturating_sub(pos);
        if rem > 3 {
            let _ = snprintf(buf.add(pos), rem, c"]}\n".as_ptr());
        } else {
            *buf.add(BUF_LEN - 1) = 0;
        }

        send_http_response(
            fd,
            200,
            c"OK".as_ptr(),
            c"application/json".as_ptr(),
            buf as *const c_char,
        );
        free(buf as *mut c_void);
    }

    #[inline(never)]
    unsafe fn handle_post_ota(
        fd: c_int,
        headers: *const c_char,
        initial_body: *const u8,
        initial_len: usize,
    ) {
        // Authentication is enforced centrally in `handle_client`.

        let mut cl_str = [0 as c_char; 32];
        if !openmac_ota_find_header(
            headers,
            c"Content-Length".as_ptr(),
            cl_str.as_mut_ptr(),
            cl_str.len(),
        ) {
            send_http_response(
                fd,
                400,
                c"Bad Request".as_ptr(),
                c"application/json".as_ptr(),
                c"{\"ok\":false,\"error\":\"missing Content-Length\"}\n".as_ptr(),
            );
            return;
        }
        let mut endptr: *mut c_char = ptr::null_mut();
        let content_len = strtoul(cl_str.as_ptr(), &mut endptr, 10);
        if endptr == cl_str.as_mut_ptr() || *endptr != 0 || content_len == 0 {
            send_http_response(
                fd,
                400,
                c"Bad Request".as_ptr(),
                c"application/json".as_ptr(),
                c"{\"ok\":false,\"error\":\"invalid Content-Length\"}\n".as_ptr(),
            );
            return;
        }

        // The integrity header is mandatory: without an out-of-band expected
        // digest the server would trust whatever valid ESP image arrives,
        // and a MITM on plain HTTP could substitute any self-consistent image.
        let mut expected_sha = [0u8; 32];
        let mut sha_hdr = [0 as c_char; 96];
        if !openmac_ota_find_header(
            headers,
            c"X-OTA-SHA256".as_ptr(),
            sha_hdr.as_mut_ptr(),
            sha_hdr.len(),
        ) || !openmac_ota_parse_hex_sha256(sha_hdr.as_ptr(), expected_sha.as_mut_ptr())
        {
            send_http_response(
                fd,
                400,
                c"Bad Request".as_ptr(),
                c"application/json".as_ptr(),
                c"{\"ok\":false,\"error\":\"missing or invalid X-OTA-SHA256\"}\n".as_ptr(),
            );
            return;
        }

        let update_part = bindings::esp_ota_get_next_update_partition(ptr::null());
        if update_part.is_null() {
            send_http_response(
                fd,
                500,
                c"Internal Server Error".as_ptr(),
                c"application/json".as_ptr(),
                c"{\"ok\":false,\"error\":\"no OTA partition\"}\n".as_ptr(),
            );
            return;
        }
        if content_len > (*update_part).size as c_ulong {
            send_http_response(
                fd,
                413,
                c"Payload Too Large".as_ptr(),
                c"application/json".as_ptr(),
                c"{\"ok\":false,\"error\":\"image exceeds OTA slot\"}\n".as_ptr(),
            );
            return;
        }

        // Keep radio on the mesh channel during flash upload.
        let _ = aquila_stream_stop();

        let chunk = malloc(OTA_CHUNK_SIZE) as *mut u8;
        if chunk.is_null() {
            send_http_response(
                fd,
                500,
                c"Internal Server Error".as_ptr(),
                c"application/json".as_ptr(),
                c"{\"ok\":false,\"error\":\"out of memory\"}\n".as_ptr(),
            );
            return;
        }

        let mut ota_hdl: bindings::esp_ota_handle_t = 0;
        let err = bindings::esp_ota_begin(
            update_part,
            bindings::APP_OTA_WITH_SEQUENTIAL_WRITES,
            &mut ota_hdl,
        );
        if err != bindings::APP_ESP_OK {
            free(chunk as *mut c_void);
            bindings::esp_log_write(
                bindings::esp_log_level_t_ESP_LOG_ERROR,
                TAG,
                c"E (%lu) %s: esp_ota_begin failed: %s\n".as_ptr(),
                bindings::esp_log_timestamp() as c_ulong,
                TAG,
                bindings::esp_err_to_name(err),
            );
            send_http_response(
                fd,
                500,
                c"Internal Server Error".as_ptr(),
                c"application/json".as_ptr(),
                c"{\"ok\":false,\"error\":\"esp_ota_begin failed\"}\n".as_ptr(),
            );
            return;
        }

        bindings::esp_log_write(
            bindings::esp_log_level_t_ESP_LOG_INFO,
            TAG,
            c"I (%lu) %s: OTA begin: target=%s size=%lu B\n".as_ptr(),
            bindings::esp_log_timestamp() as c_ulong,
            TAG,
            (*update_part).label.as_ptr(),
            content_len,
        );

        let mut sha_ctx: bindings::mbedtls_sha256_context = mem::zeroed();
        bindings::mbedtls_sha256_init(&mut sha_ctx);
        bindings::mbedtls_sha256_starts(&mut sha_ctx, 0);

        let mut received: usize = 0;
        let mut magic_checked = false;
        let mut failed = false;

        if initial_len > 0 {
            let take = initial_len.min(content_len as usize);
            if *initial_body != 0xe9 {
                bindings::esp_log_write(
                    bindings::esp_log_level_t_ESP_LOG_ERROR,
                    TAG,
                    c"E (%lu) %s: invalid ESP image magic 0x%02x\n".as_ptr(),
                    bindings::esp_log_timestamp() as c_ulong,
                    TAG,
                    (*initial_body) as c_uint,
                );
                failed = true;
            } else {
                magic_checked = true;
                bindings::mbedtls_sha256_update(&mut sha_ctx, initial_body, take);
                let werr = bindings::esp_ota_write(ota_hdl, initial_body as *const c_void, take);
                if werr != bindings::APP_ESP_OK {
                    bindings::esp_log_write(
                        bindings::esp_log_level_t_ESP_LOG_ERROR,
                        TAG,
                        c"E (%lu) %s: esp_ota_write failed: %s\n".as_ptr(),
                        bindings::esp_log_timestamp() as c_ulong,
                        TAG,
                        bindings::esp_err_to_name(werr),
                    );
                    failed = true;
                } else {
                    received += take;
                }
            }
        }

        let mut tv: bindings::timeval = mem::zeroed();
        tv.tv_sec = 15;
        let _ = bindings::lwip_setsockopt(
            fd,
            bindings::APP_SOL_SOCKET,
            bindings::APP_SO_RCVTIMEO,
            &tv as *const _ as *const c_void,
            mem::size_of::<bindings::timeval>() as bindings::socklen_t,
        );

        while !failed && received < content_len as usize {
            let remain = (content_len as usize) - received;
            let to_read = remain.min(OTA_CHUNK_SIZE);
            let n = bindings::lwip_recv(fd, chunk as *mut c_void, to_read, 0);
            if n <= 0 {
                bindings::esp_log_write(
                    bindings::esp_log_level_t_ESP_LOG_ERROR,
                    TAG,
                    c"E (%lu) %s: OTA recv aborted at %u/%lu B (errno=%d)\n".as_ptr(),
                    bindings::esp_log_timestamp() as c_ulong,
                    TAG,
                    received as c_uint,
                    content_len,
                    get_errno(),
                );
                failed = true;
                break;
            }
            if !magic_checked {
                if *chunk != 0xe9 {
                    bindings::esp_log_write(
                        bindings::esp_log_level_t_ESP_LOG_ERROR,
                        TAG,
                        c"E (%lu) %s: invalid ESP image magic 0x%02x\n".as_ptr(),
                        bindings::esp_log_timestamp() as c_ulong,
                        TAG,
                        (*chunk) as c_uint,
                    );
                    failed = true;
                    break;
                }
                magic_checked = true;
            }
            let n_usize = n as usize;
            bindings::mbedtls_sha256_update(&mut sha_ctx, chunk, n_usize);
            let werr = bindings::esp_ota_write(ota_hdl, chunk as *const c_void, n_usize);
            if werr != bindings::APP_ESP_OK {
                bindings::esp_log_write(
                    bindings::esp_log_level_t_ESP_LOG_ERROR,
                    TAG,
                    c"E (%lu) %s: esp_ota_write failed at %u B: %s\n".as_ptr(),
                    bindings::esp_log_timestamp() as c_ulong,
                    TAG,
                    received as c_uint,
                    bindings::esp_err_to_name(werr),
                );
                failed = true;
                break;
            }
            received += n_usize;
        }

        free(chunk as *mut c_void);

        let mut actual_sha = [0u8; 32];
        bindings::mbedtls_sha256_finish(&mut sha_ctx, actual_sha.as_mut_ptr());
        bindings::mbedtls_sha256_free(&mut sha_ctx);

        if failed {
            let _ = bindings::esp_ota_abort(ota_hdl);
            send_http_response(
                fd,
                400,
                c"Bad Request".as_ptr(),
                c"application/json".as_ptr(),
                c"{\"ok\":false,\"error\":\"OTA stream failed\"}\n".as_ptr(),
            );
            return;
        }

        if actual_sha != expected_sha {
            let _ = bindings::esp_ota_abort(ota_hdl);
            bindings::esp_log_write(
                bindings::esp_log_level_t_ESP_LOG_ERROR,
                TAG,
                c"E (%lu) %s: OTA SHA-256 mismatch\n".as_ptr(),
                bindings::esp_log_timestamp() as c_ulong,
                TAG,
            );
            send_http_response(
                fd,
                400,
                c"Bad Request".as_ptr(),
                c"application/json".as_ptr(),
                c"{\"ok\":false,\"error\":\"sha256 mismatch\"}\n".as_ptr(),
            );
            return;
        }

        let err = bindings::esp_ota_end(ota_hdl);
        if err != bindings::APP_ESP_OK {
            bindings::esp_log_write(
                bindings::esp_log_level_t_ESP_LOG_ERROR,
                TAG,
                c"E (%lu) %s: esp_ota_end failed: %s\n".as_ptr(),
                bindings::esp_log_timestamp() as c_ulong,
                TAG,
                bindings::esp_err_to_name(err),
            );
            send_http_response(
                fd,
                400,
                c"Bad Request".as_ptr(),
                c"application/json".as_ptr(),
                c"{\"ok\":false,\"error\":\"esp_ota_end failed\"}\n".as_ptr(),
            );
            return;
        }

        let err = bindings::esp_ota_set_boot_partition(update_part);
        if err != bindings::APP_ESP_OK {
            bindings::esp_log_write(
                bindings::esp_log_level_t_ESP_LOG_ERROR,
                TAG,
                c"E (%lu) %s: esp_ota_set_boot_partition failed: %s\n".as_ptr(),
                bindings::esp_log_timestamp() as c_ulong,
                TAG,
                bindings::esp_err_to_name(err),
            );
            send_http_response(
                fd,
                500,
                c"Internal Server Error".as_ptr(),
                c"application/json".as_ptr(),
                c"{\"ok\":false,\"error\":\"set boot partition failed\"}\n".as_ptr(),
            );
            return;
        }

        let mut sha_out = [0u8; 65];
        format_hex(&actual_sha, &mut sha_out);
        let mut resp = [0 as c_char; 256];
        snprintf(
            resp.as_mut_ptr(),
            resp.len(),
            c"{\"ok\":true,\"bytes\":%u,\"partition\":\"%s\",\"sha256\":\"%s\"}\n".as_ptr(),
            received as c_uint,
            (*update_part).label.as_ptr(),
            sha_out.as_ptr() as *const c_char,
        );
        send_http_response(
            fd,
            200,
            c"OK".as_ptr(),
            c"application/json".as_ptr(),
            resp.as_ptr(),
        );
        bindings::esp_log_write(
            bindings::esp_log_level_t_ESP_LOG_INFO,
            TAG,
            c"I (%lu) %s: OTA complete (%u B -> %s), rebooting\n".as_ptr(),
            bindings::esp_log_timestamp() as c_ulong,
            TAG,
            received as c_uint,
            (*update_part).label.as_ptr(),
        );

        bindings::lwip_close(fd);
        bindings::vTaskDelay(pd_ms_to_ticks(350));
        bindings::esp_restart();
    }

    #[inline(never)]
    unsafe fn handle_post_cmd(
        fd: c_int,
        headers: *const c_char,
        initial_body: *const u8,
        initial_len: usize,
    ) {
        // Authentication is enforced centrally in `handle_client`.

        if !sdkconfig::CONFIG_OPENMAC_BENCH_CLI {
            send_http_response(
                fd,
                501,
                c"Not Implemented".as_ptr(),
                c"application/json".as_ptr(),
                c"{\"ok\":false,\"error\":\"bench CLI disabled\"}\n".as_ptr(),
            );
            return;
        }

        let mut cl_str = [0 as c_char; 32];
        let mut want = initial_len;
        if openmac_ota_find_header(
            headers,
            c"Content-Length".as_ptr(),
            cl_str.as_mut_ptr(),
            cl_str.len(),
        ) {
            let parsed = strtoul(cl_str.as_ptr(), ptr::null_mut(), 10) as usize;
            if parsed > OTA_CMD_MAX_LEN {
                send_http_response(
                    fd,
                    400,
                    c"Bad Request".as_ptr(),
                    c"application/json".as_ptr(),
                    c"{\"ok\":false,\"error\":\"command too long\"}\n".as_ptr(),
                );
                return;
            }
            want = parsed;
        }

        let mut cmd = [0u8; OTA_CMD_MAX_LEN + 1];
        let mut got = initial_len.min(want).min(OTA_CMD_MAX_LEN);
        if got > 0 {
            ptr::copy_nonoverlapping(initial_body, cmd.as_mut_ptr(), got);
        }

        let mut tv: bindings::timeval = mem::zeroed();
        tv.tv_sec = 2;
        let _ = bindings::lwip_setsockopt(
            fd,
            bindings::APP_SOL_SOCKET,
            bindings::APP_SO_RCVTIMEO,
            &tv as *const _ as *const c_void,
            mem::size_of::<bindings::timeval>() as bindings::socklen_t,
        );

        while got < want && got < OTA_CMD_MAX_LEN {
            let n = bindings::lwip_recv(
                fd,
                cmd.as_mut_ptr().add(got) as *mut c_void,
                want - got,
                0,
            );
            if n <= 0 {
                break;
            }
            got += n as usize;
        }
        cmd[got] = 0;
        while got > 0 && (cmd[got - 1] == b'\r' || cmd[got - 1] == b'\n') {
            got -= 1;
            cmd[got] = 0;
        }
        if got == 0 {
            send_http_response(
                fd,
                400,
                c"Bad Request".as_ptr(),
                c"application/json".as_ptr(),
                c"{\"ok\":false,\"error\":\"empty command\"}\n".as_ptr(),
            );
            return;
        }

        bindings::esp_log_write(
            bindings::esp_log_level_t_ESP_LOG_INFO,
            TAG,
            c"I (%lu) %s: remote cmd: %s\n".as_ptr(),
            bindings::esp_log_timestamp() as c_ulong,
            TAG,
            cmd.as_ptr() as *const c_char,
        );
        openmac_cli_exec_line(cmd.as_ptr() as *const c_char);
        send_http_response(
            fd,
            200,
            c"OK".as_ptr(),
            c"application/json".as_ptr(),
            c"{\"ok\":true}\n".as_ptr(),
        );
    }

    #[inline(never)]
    unsafe fn handle_client(fd: c_int) {
        let mut tv: bindings::timeval = mem::zeroed();
        tv.tv_sec = 5;
        let _ = bindings::lwip_setsockopt(
            fd,
            bindings::APP_SOL_SOCKET,
            bindings::APP_SO_RCVTIMEO,
            &tv as *const _ as *const c_void,
            mem::size_of::<bindings::timeval>() as bindings::socklen_t,
        );

        let mut buf = [0u8; OTA_HDR_BUF_SIZE + 1];
        let mut used: usize = 0;
        let mut hdr_end_pos: Option<usize> = None;

        while used < OTA_HDR_BUF_SIZE {
            let n = bindings::lwip_recv(
                fd,
                buf.as_mut_ptr().add(used) as *mut c_void,
                OTA_HDR_BUF_SIZE - used,
                0,
            );
            if n <= 0 {
                bindings::lwip_close(fd);
                return;
            }
            used += n as usize;
            buf[used] = 0;
            if let Some(pos) = buf[..used].windows(4).position(|w| w == b"\r\n\r\n") {
                hdr_end_pos = Some(pos);
                break;
            }
        }

        let Some(hdr_end) = hdr_end_pos else {
            send_http_response(
                fd,
                431,
                c"Request Header Fields Too Large".as_ptr(),
                c"application/json".as_ptr(),
                c"{\"ok\":false,\"error\":\"headers too large\"}\n".as_ptr(),
            );
            bindings::lwip_close(fd);
            return;
        };

        let Some(first_eol) = buf[..hdr_end].windows(2).position(|w| w == b"\r\n") else {
            send_http_response(
                fd,
                400,
                c"Bad Request".as_ptr(),
                c"application/json".as_ptr(),
                c"{\"ok\":false,\"error\":\"bad request line\"}\n".as_ptr(),
            );
            bindings::lwip_close(fd);
            return;
        };

        buf[first_eol] = 0;
        buf[hdr_end] = 0;

        let mut method = [0 as c_char; 12];
        let mut path = [0 as c_char; 64];
        if !openmac_ota_parse_request_line(
            buf.as_ptr() as *const c_char,
            method.as_mut_ptr(),
            method.len(),
            path.as_mut_ptr(),
            path.len(),
        ) {
            send_http_response(
                fd,
                400,
                c"Bad Request".as_ptr(),
                c"application/json".as_ptr(),
                c"{\"ok\":false,\"error\":\"malformed request line\"}\n".as_ptr(),
            );
            bindings::lwip_close(fd);
            return;
        }

        let headers = buf.as_ptr().add(first_eol + 2) as *const c_char;
        let initial_body = buf.as_ptr().add(hdr_end + 4);
        let initial_len = used - (hdr_end + 4);

        // Single authentication gate for every route. When a usable token is
        // configured, even GET /status and GET /ble/scan require it (they
        // disclose MAC, firmware build info and nearby BLE devices). With an
        // unset/over-long token the operator policy keeps serving open; the
        // startup warning in `openmac_ota_server_start` covers that case.
        if !check_auth_token(headers) {
            send_http_response(
                fd,
                401,
                c"Unauthorized".as_ptr(),
                c"application/json".as_ptr(),
                c"{\"ok\":false,\"error\":\"unauthorized\"}\n".as_ptr(),
            );
            bindings::lwip_close(fd);
            return;
        }

        if strcmp(method.as_ptr(), c"GET".as_ptr()) == 0
            && strcmp(path.as_ptr(), c"/status".as_ptr()) == 0
        {
            handle_get_status(fd);
        } else if strcmp(method.as_ptr(), c"GET".as_ptr()) == 0
            && strcmp(path.as_ptr(), c"/ble/scan".as_ptr()) == 0
        {
            handle_get_ble_scan(fd);
        } else if strcmp(method.as_ptr(), c"POST".as_ptr()) == 0
            && strcmp(path.as_ptr(), c"/ota".as_ptr()) == 0
        {
            handle_post_ota(fd, headers, initial_body, initial_len);
        } else if strcmp(method.as_ptr(), c"POST".as_ptr()) == 0
            && strcmp(path.as_ptr(), c"/ota/confirm".as_ptr()) == 0
        {
            if !check_auth_token(headers) {
                send_http_response(
                    fd,
                    401,
                    c"Unauthorized".as_ptr(),
                    c"application/json".as_ptr(),
                    c"{\"ok\":false,\"error\":\"unauthorized\"}\n".as_ptr(),
                );
            } else {
                let err = openmac_ota_confirm_valid();
                if err == bindings::APP_ESP_OK {
                    send_http_response(
                        fd,
                        200,
                        c"OK".as_ptr(),
                        c"application/json".as_ptr(),
                        c"{\"ok\":true}\n".as_ptr(),
                    );
                } else {
                    send_http_response(
                        fd,
                        500,
                        c"Internal Server Error".as_ptr(),
                        c"application/json".as_ptr(),
                        c"{\"ok\":false,\"error\":\"confirm failed\"}\n".as_ptr(),
                    );
                }
            }
        } else if strcmp(method.as_ptr(), c"POST".as_ptr()) == 0
            && strcmp(path.as_ptr(), c"/cmd".as_ptr()) == 0
        {
            handle_post_cmd(fd, headers, initial_body, initial_len);
        } else if strcmp(method.as_ptr(), c"POST".as_ptr()) == 0
            && strcmp(path.as_ptr(), c"/reboot".as_ptr()) == 0
        {
            if !check_auth_token(headers) {
                send_http_response(
                    fd,
                    401,
                    c"Unauthorized".as_ptr(),
                    c"application/json".as_ptr(),
                    c"{\"ok\":false,\"error\":\"unauthorized\"}\n".as_ptr(),
                );
            } else {
                send_http_response(
                    fd,
                    200,
                    c"OK".as_ptr(),
                    c"application/json".as_ptr(),
                    c"{\"ok\":true}\n".as_ptr(),
                );
                bindings::lwip_close(fd);
                bindings::vTaskDelay(pd_ms_to_ticks(250));
                bindings::esp_restart();
            }
        } else {
            send_http_response(
                fd,
                404,
                c"Not Found".as_ptr(),
                c"application/json".as_ptr(),
                c"{\"ok\":false,\"error\":\"not found\"}\n".as_ptr(),
            );
        }

        bindings::lwip_close(fd);
    }

    unsafe extern "C" fn openmac_ota_task(_arg: *mut c_void) {
        let mut listen_fd: c_int = -1;
        while listen_fd < 0 {
            listen_fd = bindings::lwip_socket(
                bindings::APP_AF_INET,
                bindings::APP_SOCK_STREAM,
                bindings::APP_IPPROTO_TCP,
            );
            if listen_fd < 0 {
                bindings::vTaskDelay(pd_ms_to_ticks(1000));
                continue;
            }
            let opt: c_int = 1;
            let _ = bindings::lwip_setsockopt(
                listen_fd,
                bindings::APP_SOL_SOCKET,
                bindings::APP_SO_REUSEADDR,
                &opt as *const _ as *const c_void,
                mem::size_of::<c_int>() as bindings::socklen_t,
            );

            let mut tv: bindings::timeval = mem::zeroed();
            tv.tv_sec = 1;
            let _ = bindings::lwip_setsockopt(
                listen_fd,
                bindings::APP_SOL_SOCKET,
                bindings::APP_SO_RCVTIMEO,
                &tv as *const _ as *const c_void,
                mem::size_of::<bindings::timeval>() as bindings::socklen_t,
            );

            let mut addr: bindings::sockaddr_in = mem::zeroed();
            addr.sin_family = bindings::APP_AF_INET as _;
            addr.sin_port = (sdkconfig::CONFIG_OPENMAC_OTA_PORT as u16).to_be();
            addr.sin_addr.s_addr = bindings::APP_INADDR_ANY.to_be();

            if bindings::lwip_bind(
                listen_fd,
                &addr as *const _ as *const bindings::sockaddr,
                mem::size_of::<bindings::sockaddr_in>() as bindings::socklen_t,
            ) != 0
                || bindings::lwip_listen(listen_fd, 2) != 0
            {
                bindings::lwip_close(listen_fd);
                listen_fd = -1;
                bindings::vTaskDelay(pd_ms_to_ticks(1000));
                continue;
            }
        }

        bindings::esp_log_write(
            bindings::esp_log_level_t_ESP_LOG_INFO,
            TAG,
            c"I (%lu) %s: OTA/remote server listening on TCP port %d\n".as_ptr(),
            bindings::esp_log_timestamp() as c_ulong,
            TAG,
            sdkconfig::CONFIG_OPENMAC_OTA_PORT as c_int,
        );

        loop {
            if S_PENDING_VERIFY.load(Ordering::Relaxed) && S_IP_UP.load(Ordering::Acquire) {
                S_IP_LOCK.enter();
                let ip_up_us = *S_IP_UP_US.get();
                S_IP_LOCK.exit();
                let elapsed_us = bindings::esp_timer_get_time() - ip_up_us;
                if elapsed_us >= sdkconfig::CONFIG_OPENMAC_OTA_CONFIRM_DELAY_S * 1_000_000 {
                    let _ = openmac_ota_confirm_valid();
                }
            }

            let mut peer: bindings::sockaddr_in = mem::zeroed();
            let mut peer_len = mem::size_of::<bindings::sockaddr_in>() as bindings::socklen_t;
            let client_fd = bindings::lwip_accept(
                listen_fd,
                &mut peer as *mut _ as *mut bindings::sockaddr,
                &mut peer_len,
            );
            if client_fd >= 0 {
                handle_client(client_fd);
            }
        }
    }

    #[no_mangle]
    pub unsafe extern "C" fn openmac_ota_server_start() -> bindings::esp_err_t {
        if !sdkconfig::CONFIG_OPENMAC_OTA_ENABLE {
            return bindings::APP_ESP_OK;
        }
        if !(*S_OTA_TASK.get()).is_null() {
            return bindings::APP_ESP_OK;
        }

        // Operator policy is "warn and keep serving", so an unusable token
        // configuration must be impossible to miss in the boot log.
        match openmac_ota_token_policy(sdkconfig::CONFIG_OPENMAC_OTA_TOKEN) {
            OtaTokenPolicy::Unset => bindings::esp_log_write(
                bindings::esp_log_level_t_ESP_LOG_ERROR,
                TAG,
                c"E (%lu) %s: SECURITY WARNING: CONFIG_OPENMAC_OTA_TOKEN is EMPTY - the OTA/CLI/reboot server accepts UNAUTHENTICATED requests from any network peer. Set a token of 1..=127 characters.\n".as_ptr(),
                bindings::esp_log_timestamp() as c_ulong,
                TAG,
            ),
            OtaTokenPolicy::TooLong => bindings::esp_log_write(
                bindings::esp_log_level_t_ESP_LOG_ERROR,
                TAG,
                c"E (%lu) %s: SECURITY WARNING: CONFIG_OPENMAC_OTA_TOKEN exceeds 127 characters; comparing it would silently truncate, so OTA authentication is DISABLED. Set a token of 1..=127 characters.\n".as_ptr(),
                bindings::esp_log_timestamp() as c_ulong,
                TAG,
            ),
            OtaTokenPolicy::RequireToken => {}
        }

        let running = bindings::esp_ota_get_running_partition();
        let mut ota_state: bindings::esp_ota_img_states_t =
            bindings::esp_ota_img_states_t_ESP_OTA_IMG_UNDEFINED;
        if !running.is_null()
            && bindings::esp_ota_get_state_partition(running, &mut ota_state)
                == bindings::APP_ESP_OK
        {
            let pending = ota_state == bindings::esp_ota_img_states_t_ESP_OTA_IMG_PENDING_VERIFY;
            S_PENDING_VERIFY.store(pending, Ordering::Relaxed);
            bindings::esp_log_write(
                bindings::esp_log_level_t_ESP_LOG_INFO,
                TAG,
                c"I (%lu) %s: running partition=%s state=%d pending_verify=%d\n".as_ptr(),
                bindings::esp_log_timestamp() as c_ulong,
                TAG,
                (*running).label.as_ptr(),
                ota_state as c_int,
                if pending { 1 } else { 0 },
            );
        }

        let ok = bindings::xTaskCreatePinnedToCore(
            Some(openmac_ota_task),
            c"openmac_ota".as_ptr(),
            5120,
            ptr::null_mut(),
            4,
            S_OTA_TASK.get(),
            bindings::APP_TSK_NO_AFFINITY,
        );
        if ok != bindings::APP_PD_PASS {
            *S_OTA_TASK.get() = ptr::null_mut();
            return bindings::APP_ESP_ERR_NO_MEM;
        }
        bindings::APP_ESP_OK
    }

    #[no_mangle]
    pub unsafe extern "C" fn openmac_ota_notify_ip_up() {
        if !sdkconfig::CONFIG_OPENMAC_OTA_ENABLE {
            return;
        }
        if !S_IP_UP.load(Ordering::Acquire) {
            let now = bindings::esp_timer_get_time();
            S_IP_LOCK.enter();
            *S_IP_UP_US.get() = now;
            S_IP_LOCK.exit();
            S_IP_UP.store(true, Ordering::Release);
        }
    }

    #[no_mangle]
    pub unsafe extern "C" fn openmac_ota_confirm_valid() -> bindings::esp_err_t {
        if !sdkconfig::CONFIG_OPENMAC_OTA_ENABLE {
            return bindings::APP_ESP_OK;
        }
        let err = bindings::esp_ota_mark_app_valid_cancel_rollback();
        if err == bindings::APP_ESP_OK {
            S_PENDING_VERIFY.store(false, Ordering::Relaxed);
            bindings::esp_log_write(
                bindings::esp_log_level_t_ESP_LOG_INFO,
                TAG,
                c"I (%lu) %s: OTA image confirmed valid (rollback cancelled)\n".as_ptr(),
                bindings::esp_log_timestamp() as c_ulong,
                TAG,
            );
        } else {
            bindings::esp_log_write(
                bindings::esp_log_level_t_ESP_LOG_WARN,
                TAG,
                c"W (%lu) %s: esp_ota_mark_app_valid_cancel_rollback: %s\n".as_ptr(),
                bindings::esp_log_timestamp() as c_ulong,
                TAG,
                bindings::esp_err_to_name(err),
            );
        }
        err
    }

    #[no_mangle]
    pub unsafe extern "C" fn openmac_ota_print_status() {
        if !sdkconfig::CONFIG_OPENMAC_OTA_ENABLE {
            printf(c"ota status: disabled\n".as_ptr());
            return;
        }
        let running = bindings::esp_ota_get_running_partition();
        // NULL-safe: the app descriptor can be absent when that component is disabled.
        let desc = bindings::esp_app_get_description();
        let mut sha_hex = [0u8; 17];
        if !desc.is_null() {
            format_hex(&(&(*desc).app_elf_sha256)[..8], &mut sha_hex);
        }
        let part_label = if !running.is_null() {
            (*running).label.as_ptr()
        } else {
            c"unknown".as_ptr()
        };
        let version_p = if !desc.is_null() {
            (*desc).version.as_ptr()
        } else {
            c"unknown".as_ptr()
        };
        printf(
            c"ota status: partition=%s version=%s sha256=%s pending_verify=%d port=%d\n".as_ptr(),
            part_label,
            version_p,
            sha_hex.as_ptr() as *const c_char,
            if S_PENDING_VERIFY.load(Ordering::Relaxed) { 1 } else { 0 },
            sdkconfig::CONFIG_OPENMAC_OTA_PORT as c_int,
        );
    }
}

#[cfg(openmac_has_app_bindings)]
pub use device::*;
