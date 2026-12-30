//! Port of `main/main.c` — hardware task launcher, built-in TCP/UDP iperf,
//! interactive UART/remote bench CLI, and `app_main` entry point.

#[cfg(openmac_has_app_bindings)]
pub mod device {
    use crate::bindings;
    use crate::mac::device::{
        openmac_init_mac_addresses, openmac_mesh_set_dhcp, openmac_mesh_set_static_ip,
        openmac_netif_print_status, openmac_netif_set_mesh_active, openmac_netif_start,
        openmac_netif_up,
        openmac_ping_host,
    };
    use crate::ota_server::device::{
        openmac_ota_confirm_valid, openmac_ota_print_status, openmac_ota_server_start,
    };
    use crate::util::{
        atoi, calloc, esp_error_check, free, get_errno, getchar, malloc, pd_ms_to_ticks, printf,
        strcmp, strlen, SyncCell,
    };
    use core::ffi::{c_char, c_double, c_int, c_uint, c_ulong, c_ulonglong, c_void};
    use core::mem;
    use core::ptr;
    use core::sync::atomic::{AtomicBool, Ordering};
    use openmac_csi::{aquila_filter_mode_t, aquila_sweep_mode_t, AQCI_DEFAULT_UDP_PORT};
    use openmac_idf_sys::sdkconfig;

    const TAG: *const c_char = c"main".as_ptr();
    const OPENMAC_IPERF_PORT: u16 = 5001;
    const OPENMAC_IPERF_BUFSZ: usize = 1460;

    extern "C" {
        fn wifi_hardware_task(pv_arguments: *mut c_void);
        fn get_phy_version_str() -> *const c_char;

        fn esp_wifi_init(config: *const bindings::wifi_init_config_t) -> bindings::esp_err_t;
        fn esp_wifi_start() -> bindings::esp_err_t;
        fn esp_wifi_stop() -> bindings::esp_err_t;
        fn esp_wifi_connect() -> bindings::esp_err_t;
        fn esp_wifi_disconnect() -> bindings::esp_err_t;
        fn esp_wifi_set_mode(mode: bindings::wifi_mode_t) -> bindings::esp_err_t;
        fn esp_wifi_get_mode(mode: *mut bindings::wifi_mode_t) -> bindings::esp_err_t;
        fn esp_wifi_set_config(
            interface: bindings::wifi_interface_t,
            conf: *mut bindings::wifi_config_t,
        ) -> bindings::esp_err_t;
        fn esp_wifi_set_channel(
            primary: u8,
            second: bindings::wifi_second_chan_t,
        ) -> bindings::esp_err_t;
        fn esp_wifi_get_channel(
            primary: *mut u8,
            second: *mut bindings::wifi_second_chan_t,
        ) -> bindings::esp_err_t;
        fn esp_wifi_get_mac(
            ifx: bindings::wifi_interface_t,
            mac: *mut u8,
        ) -> bindings::esp_err_t;
        fn esp_wifi_deauth_sta(aid: u16) -> bindings::esp_err_t;
        fn esp_wifi_scan_start(
            config: *const bindings::wifi_scan_config_t,
            block: bool,
        ) -> bindings::esp_err_t;
        fn esp_wifi_scan_get_ap_records(
            number: *mut u16,
            ap_records: *mut bindings::wifi_ap_record_t,
        ) -> bindings::esp_err_t;
        fn esp_wifi_sta_get_ap_info(
            ap_info: *mut bindings::wifi_ap_record_t,
        ) -> bindings::esp_err_t;
        fn esp_wifi_ap_get_sta_list(sta: *mut bindings::wifi_sta_list_t) -> bindings::esp_err_t;
        fn openmac_wifi_set_mesh_mode(
            mesh_id: *const c_char,
            passphrase: *const c_char,
            is_root: bool,
        ) -> bindings::esp_err_t;
        fn openmac_wifi_set_mesh_ap_mode(
            mesh_id: *const c_char,
            mesh_passphrase: *const c_char,
            is_root: bool,
            ap_ssid: *const c_char,
            ap_passphrase: *const c_char,
        ) -> bindings::esp_err_t;
        fn openmac_wifi_set_runtime_mode(mode: bindings::wifi_mode_t) -> bindings::esp_err_t;

        fn aquila_stream_start(udp_ip: *const c_char, udp_port: u16) -> bindings::esp_err_t;
        fn aquila_stream_stop() -> bindings::esp_err_t;
        fn aquila_stream_print_status();
        fn aquila_stream_request_dump(count: u32);
        fn aquila_stream_set_gain_lock(enable: bool, gain_idx: c_int) -> bindings::esp_err_t;
        fn aquila_stream_set_sweep(mode: aquila_sweep_mode_t) -> bindings::esp_err_t;
        fn aquila_stream_set_loop_ccw(ccw: bool);
        fn aquila_stream_send_probe(ht40: bool, count: u32) -> bindings::esp_err_t;
        fn aquila_stream_set_rate_limit(peer_ms: u32, global_ms: u32);
        fn aquila_stream_set_filter(mode: aquila_filter_mode_t);
        fn aquila_stream_set_beacon_ms(interval_ms: u32);

        #[cfg(openmac_coex_ble_self_test)]
        fn openmac_coex_ble_test_start();
    }

    static S_HW_TASK_STARTED: AtomicBool = AtomicBool::new(false);

    #[no_mangle]
    pub unsafe extern "C" fn openmac_ensure_hw_started() {
        if S_HW_TASK_STARTED.swap(true, Ordering::AcqRel) {
            return;
        }
        openmac_init_mac_addresses();
        let task_ok = bindings::xTaskCreatePinnedToCore(
            Some(wifi_hardware_task),
            c"wifi_hardware".as_ptr(),
            6144,
            ptr::null_mut(),
            23,
            ptr::null_mut(),
            0,
        );
        assert_eq!(task_ok, bindings::APP_PD_PASS);
    }

    /* ======================================================================
     * Built-in TCP/UDP iperf and interactive CLI
     * ====================================================================== */

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct openmac_iperf_cfg_t {
        is_server: bool,
        is_udp: bool,
        duration_s: u32,
        dst_ip: bindings::in_addr,
    }

    static S_IPERF_TASK: SyncCell<bindings::TaskHandle_t> = SyncCell::new(ptr::null_mut());
    static S_IPERF_ABORT: AtomicBool = AtomicBool::new(false);

    unsafe fn iperf_report_interval(sec_idx: u32, bytes: u64, dt_us: i64) {
        let secs: c_double = if dt_us > 0 {
            (dt_us as c_double) / 1_000_000.0
        } else {
            1.0
        };
        let mbps: c_double = ((bytes as c_double) * 8.0) / (secs * 1_000_000.0);
        printf(
            c"[%2u-%2u s] %llu bytes  %.2f Mbps\n".as_ptr(),
            sec_idx as c_uint,
            (sec_idx + 1) as c_uint,
            bytes as c_ulonglong,
            mbps,
        );
    }

    unsafe fn iperf_report_summary(total_bytes: u64, total_us: i64) {
        let total_s: c_double = if total_us > 0 {
            (total_us as c_double) / 1_000_000.0
        } else {
            0.001
        };
        let mbps: c_double = ((total_bytes as c_double) * 8.0) / (total_s * 1_000_000.0);
        printf(
            c"[SUM] %llu bytes in %.2f s  %.2f Mbps\n".as_ptr(),
            total_bytes as c_ulonglong,
            total_s,
            mbps,
        );
    }

    unsafe extern "C" fn openmac_iperf_task(arg: *mut c_void) {
        let cfg = *(arg as *const openmac_iperf_cfg_t);
        free(arg);

        let buf = malloc(OPENMAC_IPERF_BUFSZ) as *mut u8;
        if buf.is_null() {
            printf(c"iperf: out of memory\n".as_ptr());
            *S_IPERF_TASK.get() = ptr::null_mut();
            bindings::vTaskDelete(ptr::null_mut());
            return;
        }
        for i in 0..OPENMAC_IPERF_BUFSZ {
            *buf.add(i) = b'0' + ((i % 10) as u8);
        }

        let mut tv: bindings::timeval = mem::zeroed();
        tv.tv_sec = 1;

        let mut total_bytes: u64 = 0;
        let mut interval_bytes: u64 = 0;
        let mut start_us: i64 = bindings::esp_timer_get_time();
        let mut last_report_us: i64 = start_us;
        let mut sec_idx: u32 = 0;
        let mut have_traffic = false;

        'done: {
            if cfg.is_server && !cfg.is_udp {
                let listen_fd = bindings::lwip_socket(
                    bindings::APP_AF_INET,
                    bindings::APP_SOCK_STREAM,
                    bindings::APP_IPPROTO_TCP,
                );
                if listen_fd < 0 {
                    printf(c"iperf: socket failed (%d)\n".as_ptr(), get_errno());
                    break 'done;
                }
                let opt: c_int = 1;
                let _ = bindings::lwip_setsockopt(
                    listen_fd,
                    bindings::APP_SOL_SOCKET,
                    bindings::APP_SO_REUSEADDR,
                    &opt as *const _ as *const c_void,
                    mem::size_of::<c_int>() as bindings::socklen_t,
                );
                let _ = bindings::lwip_setsockopt(
                    listen_fd,
                    bindings::APP_SOL_SOCKET,
                    bindings::APP_SO_RCVTIMEO,
                    &tv as *const _ as *const c_void,
                    mem::size_of::<bindings::timeval>() as bindings::socklen_t,
                );

                let mut addr: bindings::sockaddr_in = mem::zeroed();
                addr.sin_family = bindings::APP_AF_INET as _;
                addr.sin_port = OPENMAC_IPERF_PORT.to_be();
                addr.sin_addr.s_addr = bindings::APP_INADDR_ANY.to_be();

                if bindings::lwip_bind(
                    listen_fd,
                    &addr as *const _ as *const bindings::sockaddr,
                    mem::size_of::<bindings::sockaddr_in>() as bindings::socklen_t,
                ) != 0
                    || bindings::lwip_listen(listen_fd, 1) != 0
                {
                    printf(
                        c"iperf: tcp bind/listen failed (%d)\n".as_ptr(),
                        get_errno(),
                    );
                    bindings::lwip_close(listen_fd);
                    break 'done;
                }

                printf(
                    c"iperf: TCP server listening on port %d\n".as_ptr(),
                    OPENMAC_IPERF_PORT as c_int,
                );
                let mut client_fd: c_int = -1;
                let wait_start_us = bindings::esp_timer_get_time();
                while !S_IPERF_ABORT.load(Ordering::Relaxed) {
                    let mut peer: bindings::sockaddr_in = mem::zeroed();
                    let mut peer_len =
                        mem::size_of::<bindings::sockaddr_in>() as bindings::socklen_t;
                    client_fd = bindings::lwip_accept(
                        listen_fd,
                        &mut peer as *mut _ as *mut bindings::sockaddr,
                        &mut peer_len,
                    );
                    if client_fd >= 0 {
                        let peer_ip = bindings::ip4addr_ntoa(
                            &peer.sin_addr as *const _ as *const bindings::ip4_addr_t,
                        );
                        printf(
                            c"iperf: TCP client %s:%u connected\n".as_ptr(),
                            peer_ip,
                            u16::from_be(peer.sin_port) as c_uint,
                        );
                        break;
                    }
                    let e = get_errno();
                    if e != bindings::APP_EAGAIN && e != bindings::APP_EWOULDBLOCK {
                        printf(c"iperf: accept failed (%d)\n".as_ptr(), e);
                        break;
                    }
                    if cfg.duration_s > 0
                        && (bindings::esp_timer_get_time() - wait_start_us)
                            >= (cfg.duration_s as i64) * 1_000_000
                    {
                        printf(c"iperf: server timed out waiting for client\n".as_ptr());
                        break;
                    }
                }
                bindings::lwip_close(listen_fd);

                if client_fd >= 0 {
                    let _ = bindings::lwip_setsockopt(
                        client_fd,
                        bindings::APP_SOL_SOCKET,
                        bindings::APP_SO_RCVTIMEO,
                        &tv as *const _ as *const c_void,
                        mem::size_of::<bindings::timeval>() as bindings::socklen_t,
                    );
                    start_us = bindings::esp_timer_get_time();
                    last_report_us = start_us;
                    have_traffic = true;
                    while !S_IPERF_ABORT.load(Ordering::Relaxed) {
                        let n = bindings::lwip_recv(
                            client_fd,
                            buf as *mut c_void,
                            OPENMAC_IPERF_BUFSZ,
                            0,
                        );
                        let now_us = bindings::esp_timer_get_time();
                        if n > 0 {
                            total_bytes += n as u64;
                            interval_bytes += n as u64;
                        } else if n == 0 {
                            break;
                        } else {
                            let e = get_errno();
                            if e != bindings::APP_EAGAIN && e != bindings::APP_EWOULDBLOCK {
                                printf(c"iperf: recv error (%d)\n".as_ptr(), e);
                                break;
                            }
                        }
                        if now_us - last_report_us >= 1_000_000 {
                            iperf_report_interval(
                                sec_idx,
                                interval_bytes,
                                now_us - last_report_us,
                            );
                            sec_idx += 1;
                            interval_bytes = 0;
                            last_report_us = now_us;
                        }
                        if cfg.duration_s > 0
                            && (now_us - start_us) >= (cfg.duration_s as i64) * 1_000_000
                        {
                            break;
                        }
                    }
                    bindings::lwip_close(client_fd);
                }
            } else if cfg.is_server && cfg.is_udp {
                let fd = bindings::lwip_socket(
                    bindings::APP_AF_INET,
                    bindings::APP_SOCK_DGRAM,
                    bindings::APP_IPPROTO_UDP,
                );
                if fd < 0 {
                    printf(c"iperf: socket failed (%d)\n".as_ptr(), get_errno());
                    break 'done;
                }
                let _ = bindings::lwip_setsockopt(
                    fd,
                    bindings::APP_SOL_SOCKET,
                    bindings::APP_SO_RCVTIMEO,
                    &tv as *const _ as *const c_void,
                    mem::size_of::<bindings::timeval>() as bindings::socklen_t,
                );

                let mut addr: bindings::sockaddr_in = mem::zeroed();
                addr.sin_family = bindings::APP_AF_INET as _;
                addr.sin_port = OPENMAC_IPERF_PORT.to_be();
                addr.sin_addr.s_addr = bindings::APP_INADDR_ANY.to_be();

                if bindings::lwip_bind(
                    fd,
                    &addr as *const _ as *const bindings::sockaddr,
                    mem::size_of::<bindings::sockaddr_in>() as bindings::socklen_t,
                ) != 0
                {
                    printf(c"iperf: udp bind failed (%d)\n".as_ptr(), get_errno());
                    bindings::lwip_close(fd);
                    break 'done;
                }

                printf(
                    c"iperf: UDP server listening on port %d\n".as_ptr(),
                    OPENMAC_IPERF_PORT as c_int,
                );
                let wait_start_us = bindings::esp_timer_get_time();
                let mut last_rx_us = wait_start_us;
                while !S_IPERF_ABORT.load(Ordering::Relaxed) {
                    let n = bindings::lwip_recvfrom(
                        fd,
                        buf as *mut c_void,
                        OPENMAC_IPERF_BUFSZ,
                        0,
                        ptr::null_mut(),
                        ptr::null_mut(),
                    );
                    let now_us = bindings::esp_timer_get_time();
                    if n > 0 {
                        if !have_traffic {
                            have_traffic = true;
                            start_us = now_us;
                            last_report_us = now_us;
                        }
                        total_bytes += n as u64;
                        interval_bytes += n as u64;
                        last_rx_us = now_us;
                    } else if n < 0 {
                        let e = get_errno();
                        if e != bindings::APP_EAGAIN && e != bindings::APP_EWOULDBLOCK {
                            printf(c"iperf: recvfrom error (%d)\n".as_ptr(), e);
                            break;
                        }
                    }
                    if have_traffic {
                        if now_us - last_report_us >= 1_000_000 {
                            iperf_report_interval(
                                sec_idx,
                                interval_bytes,
                                now_us - last_report_us,
                            );
                            sec_idx += 1;
                            interval_bytes = 0;
                            last_report_us = now_us;
                        }
                        if now_us - last_rx_us >= 3_000_000 {
                            break;
                        }
                        if cfg.duration_s > 0
                            && (now_us - start_us) >= (cfg.duration_s as i64) * 1_000_000
                        {
                            break;
                        }
                    } else if cfg.duration_s > 0
                        && (now_us - wait_start_us) >= (cfg.duration_s as i64) * 1_000_000
                    {
                        printf(c"iperf: UDP server timed out waiting for packets\n".as_ptr());
                        break;
                    }
                }
                bindings::lwip_close(fd);
            } else if !cfg.is_server && !cfg.is_udp {
                let fd = bindings::lwip_socket(
                    bindings::APP_AF_INET,
                    bindings::APP_SOCK_STREAM,
                    bindings::APP_IPPROTO_TCP,
                );
                if fd < 0 {
                    printf(c"iperf: socket failed (%d)\n".as_ptr(), get_errno());
                    break 'done;
                }
                let _ = bindings::lwip_setsockopt(
                    fd,
                    bindings::APP_SOL_SOCKET,
                    bindings::APP_SO_SNDTIMEO,
                    &tv as *const _ as *const c_void,
                    mem::size_of::<bindings::timeval>() as bindings::socklen_t,
                );

                let mut dst: bindings::sockaddr_in = mem::zeroed();
                dst.sin_family = bindings::APP_AF_INET as _;
                dst.sin_port = OPENMAC_IPERF_PORT.to_be();
                dst.sin_addr = cfg.dst_ip;

                let dst_str = bindings::ip4addr_ntoa(
                    &dst.sin_addr as *const _ as *const bindings::ip4_addr_t,
                );
                printf(
                    c"iperf: TCP client -> %s:%d for %u s\n".as_ptr(),
                    dst_str,
                    OPENMAC_IPERF_PORT as c_int,
                    cfg.duration_s as c_uint,
                );
                if bindings::lwip_connect(
                    fd,
                    &dst as *const _ as *const bindings::sockaddr,
                    mem::size_of::<bindings::sockaddr_in>() as bindings::socklen_t,
                ) != 0
                {
                    printf(c"iperf: connect failed (%d)\n".as_ptr(), get_errno());
                    bindings::lwip_close(fd);
                    break 'done;
                }

                start_us = bindings::esp_timer_get_time();
                last_report_us = start_us;
                have_traffic = true;
                let limit_us = (cfg.duration_s as i64) * 1_000_000;
                while !S_IPERF_ABORT.load(Ordering::Relaxed) {
                    let mut now_us = bindings::esp_timer_get_time();
                    if now_us - start_us >= limit_us {
                        break;
                    }
                    let n =
                        bindings::lwip_send(fd, buf as *const c_void, OPENMAC_IPERF_BUFSZ, 0);
                    now_us = bindings::esp_timer_get_time();
                    if n > 0 {
                        total_bytes += n as u64;
                        interval_bytes += n as u64;
                    } else {
                        let e = get_errno();
                        if e == bindings::APP_EAGAIN
                            || e == bindings::APP_EWOULDBLOCK
                            || e == bindings::APP_ENOMEM
                        {
                            bindings::vTaskDelay(pd_ms_to_ticks(5));
                        } else {
                            printf(c"iperf: send error (%d)\n".as_ptr(), e);
                            break;
                        }
                    }
                    if now_us - last_report_us >= 1_000_000 {
                        iperf_report_interval(sec_idx, interval_bytes, now_us - last_report_us);
                        sec_idx += 1;
                        interval_bytes = 0;
                        last_report_us = now_us;
                    }
                }
                bindings::lwip_close(fd);
            } else {
                let fd = bindings::lwip_socket(
                    bindings::APP_AF_INET,
                    bindings::APP_SOCK_DGRAM,
                    bindings::APP_IPPROTO_UDP,
                );
                if fd < 0 {
                    printf(c"iperf: socket failed (%d)\n".as_ptr(), get_errno());
                    break 'done;
                }

                let mut dst: bindings::sockaddr_in = mem::zeroed();
                dst.sin_family = bindings::APP_AF_INET as _;
                dst.sin_port = OPENMAC_IPERF_PORT.to_be();
                dst.sin_addr = cfg.dst_ip;

                let dst_str = bindings::ip4addr_ntoa(
                    &dst.sin_addr as *const _ as *const bindings::ip4_addr_t,
                );
                printf(
                    c"iperf: UDP client -> %s:%d for %u s\n".as_ptr(),
                    dst_str,
                    OPENMAC_IPERF_PORT as c_int,
                    cfg.duration_s as c_uint,
                );

                start_us = bindings::esp_timer_get_time();
                last_report_us = start_us;
                have_traffic = true;
                let mut seq: u32 = 0;
                let limit_us = (cfg.duration_s as i64) * 1_000_000;
                while !S_IPERF_ABORT.load(Ordering::Relaxed) {
                    let mut now_us = bindings::esp_timer_get_time();
                    if now_us - start_us >= limit_us {
                        break;
                    }
                    let net_seq = seq.to_be();
                    seq = seq.wrapping_add(1);
                    let elapsed = now_us - start_us;
                    let net_sec = ((elapsed / 1_000_000) as u32).to_be();
                    let net_usec = ((elapsed % 1_000_000) as u32).to_be();
                    ptr::copy_nonoverlapping(&net_seq.to_ne_bytes()[0], buf, 4);
                    ptr::copy_nonoverlapping(&net_sec.to_ne_bytes()[0], buf.add(4), 4);
                    ptr::copy_nonoverlapping(&net_usec.to_ne_bytes()[0], buf.add(8), 4);

                    let n = bindings::lwip_sendto(
                        fd,
                        buf as *const c_void,
                        OPENMAC_IPERF_BUFSZ,
                        0,
                        &dst as *const _ as *const bindings::sockaddr,
                        mem::size_of::<bindings::sockaddr_in>() as bindings::socklen_t,
                    );
                    now_us = bindings::esp_timer_get_time();
                    if n > 0 {
                        total_bytes += n as u64;
                        interval_bytes += n as u64;
                    } else {
                        let e = get_errno();
                        if e == bindings::APP_ENOMEM
                            || e == bindings::APP_ENOBUFS
                            || e == bindings::APP_EAGAIN
                            || e == bindings::APP_EWOULDBLOCK
                        {
                            bindings::vTaskDelay(pd_ms_to_ticks(2));
                        } else {
                            printf(c"iperf: sendto error (%d)\n".as_ptr(), e);
                            break;
                        }
                    }
                    if now_us - last_report_us >= 1_000_000 {
                        iperf_report_interval(sec_idx, interval_bytes, now_us - last_report_us);
                        sec_idx += 1;
                        interval_bytes = 0;
                        last_report_us = now_us;
                    }
                }
                bindings::lwip_close(fd);
            }

            if have_traffic {
                let end_us = bindings::esp_timer_get_time();
                if interval_bytes > 0 {
                    iperf_report_interval(sec_idx, interval_bytes, end_us - last_report_us);
                }
                iperf_report_summary(total_bytes, end_us - start_us);
            }
        }

        free(buf as *mut c_void);
        *S_IPERF_TASK.get() = ptr::null_mut();
        bindings::vTaskDelete(ptr::null_mut());
    }

    #[inline]
    fn is_ascii_space(b: u8) -> bool {
        matches!(b, b' ' | b'\t' | b'\r' | b'\n' | 0x0b | 0x0c)
    }

    unsafe fn split_args(line: *mut c_char, argv: &mut [*mut c_char; 12]) -> usize {
        let mut argc = 0usize;
        let mut p = line;
        while *p != 0 && argc < argv.len() {
            while *p != 0 && is_ascii_space(*p as u8) {
                p = p.add(1);
            }
            if *p == 0 {
                break;
            }
            argv[argc] = p;
            argc += 1;
            while *p != 0 && !is_ascii_space(*p as u8) {
                p = p.add(1);
            }
            if *p != 0 {
                *p = 0;
                p = p.add(1);
            }
        }
        argc
    }

    unsafe fn copy_cstr_trunc(dst: *mut u8, dst_cap: usize, src: *const c_char) {
        if dst_cap == 0 {
            return;
        }
        let len = strlen(src).min(dst_cap - 1);
        ptr::copy_nonoverlapping(src as *const u8, dst, len);
        *dst.add(len) = 0;
    }

    unsafe fn cli_print_help() {
        printf(
            c"OpenMAC CLI commands:\n\
  help\n\
  status\n\
  mac\n\
  mode <mesh [ch]|sta|ap|apsta>\n\
  start | stop\n\
  sta <ssid> [pass|-] [open|wpa2|wpa3|auto]\n\
  connect | disconnect\n\
  ap <ssid> [pass]\n\
  deauth [aid]\n\
  scan [ch]\n\
  chan <1..13> [20|40+|40-]\n\
  static <ip> <mask> <gw>\n\
  csa <1..13> [20|40+|40-]\n\
  mesh <id> [pass|-] [root|nonroot]\n\
  dhcp <on|off>\n\
  ip <addr> <mask> <gw>\n\
  ping <ip> [count]\n\
  iperf <-s|-c <ip>> [-u] [-t <sec>] | iperf stop\n\
  csi on [ip] [port] | off | status | dump [n]\n\
  csi gain lock <idx>|auto | sweep ht20|ht40|off | loop on|off\n\
  csi rate <peer_ms> [global_ms] | filter probe|ht|all | beacon <ms> | probe [ht20|ht40] [n]\n\
  ota status | confirm\n\
  ble status | init | adv on [name] | adv off | gatt on [name] | gatt off | notify <text> | scan on|off|list\n\
  crypto probe | hwtx <slot> <pn> <mode> [feat9|noarm] | hwdisarm | hwccmp\n\
  sdr status | freq <mhz> | sdm <hz> | fofs <khz> | gain auto|<idx> | bw <mhz>|0\n\
  sdr cap [n] [0|1|6] | spec [n] [0|1|6] | lte <mhz> | ctdo [apply] | vco\n\
  sdr probe regs | lanes | ctrl | coex | deep\n\
  sdr tx status | stop | permit show|revoke|<e> <s> <a> <k> [p] | cw <mhz> <tone> <amp> [step] [rate] | twotone <mhz> <t1> <t2> <amp> [step] [rate]\n\
  lte scan [band|all] | mib <mhz> [ms] | sib <mhz> [ms] | attach <mhz|loopback> [apn] | detach | loopback [netif] | status | bands | netif status|init | sim status|save|load [kv]|clear\n\
  elrs status | bands | scan <mhz> [ms]\n\
  rc status | scan <mhz> [ms]\n\
  ism status | esb <mhz> [1|2] [ms] | ant [ch] [ms]\n\
  dect status | bands | scan\n\
  ntn status | bands | orbit <leo600|leo1200|meo8000|geo> <freq_mhz> | scan <mhz> [ms]\n\
  dvbt status | bands | scan\n\
  reboot\n"
                .as_ptr(),
        );
    }

    #[inline(never)]
    unsafe fn cli_handle_status() {
        let mut ch: u8 = 0;
        let mut sec: bindings::wifi_second_chan_t =
            bindings::wifi_second_chan_t_WIFI_SECOND_CHAN_NONE;
        let _ = esp_wifi_get_channel(&mut ch, &mut sec);
        let mut mode: bindings::wifi_mode_t = bindings::wifi_mode_t_WIFI_MODE_NULL;
        let _ = esp_wifi_get_mode(&mut mode);
        printf(
            c"mode=%d ch=%u sec=%d\n".as_ptr(),
            mode as c_int,
            ch as c_uint,
            sec as c_int,
        );
        let mut ap_info: bindings::wifi_ap_record_t = mem::zeroed();
        if esp_wifi_sta_get_ap_info(&mut ap_info) == bindings::APP_ESP_OK {
            printf(
                c"sta connected: ssid=%s bssid=%02x:%02x:%02x:%02x:%02x:%02x rssi=%d auth=%d ht40=%d\n"
                    .as_ptr(),
                ap_info.ssid.as_ptr() as *const c_char,
                ap_info.bssid[0] as c_uint,
                ap_info.bssid[1] as c_uint,
                ap_info.bssid[2] as c_uint,
                ap_info.bssid[3] as c_uint,
                ap_info.bssid[4] as c_uint,
                ap_info.bssid[5] as c_uint,
                ap_info.rssi as c_int,
                ap_info.authmode as c_int,
                if ap_info.bandwidth == bindings::wifi_bandwidth_t_WIFI_BW_HT40 {
                    1
                } else {
                    0
                },
            );
        }
        let mut sta_list: bindings::wifi_sta_list_t = mem::zeroed();
        if esp_wifi_ap_get_sta_list(&mut sta_list) == bindings::APP_ESP_OK && sta_list.num > 0 {
            printf(c"ap clients (%d):\n".as_ptr(), sta_list.num);
            for i in 0..(sta_list.num as usize) {
                let s = &sta_list.sta[i];
                printf(
                    c"  [%d] %02x:%02x:%02x:%02x:%02x:%02x rssi=%d\n".as_ptr(),
                    i as c_int,
                    s.mac[0] as c_uint,
                    s.mac[1] as c_uint,
                    s.mac[2] as c_uint,
                    s.mac[3] as c_uint,
                    s.mac[4] as c_uint,
                    s.mac[5] as c_uint,
                    s.rssi as c_int,
                );
            }
        }
        openmac_netif_print_status();
    }

    #[inline(never)]
    unsafe fn cli_handle_ble(argc: usize, argv: &[*mut c_char]) {
        if strcmp(argv[1], c"status".as_ptr()) == 0 {
            let mut st = openmac_ble::OpenmacBleStatus::default();
            openmac_ble::openmac_ble_get_status(&mut st);
            printf(
                c"ble: inited=%d ver=0x%08lx mac=%02x:%02x:%02x:%02x:%02x:%02x adv=%d scan=%d connectable=%d conn=%d conn_cnt=%lu conn_evt=%lu conn_rx=%lu conn_tx=%lu gatt_rx=%lu gatt_tx=%lu events=%lu scan_pkts=%lu scan_devs=%lu tx_irq=%lu rx_irq=%lu end_irq=%lu skip_irq=%lu err_irq=%lu err_stat=0x%08lx fsm_err=0x%08lx\n"
                    .as_ptr(),
                if st.inited { 1 } else { 0 } as c_int,
                st.rwble_version as c_ulong,
                st.bd_addr[0] as c_uint,
                st.bd_addr[1] as c_uint,
                st.bd_addr[2] as c_uint,
                st.bd_addr[3] as c_uint,
                st.bd_addr[4] as c_uint,
                st.bd_addr[5] as c_uint,
                if st.adv_active { 1 } else { 0 } as c_int,
                if st.scan_active { 1 } else { 0 } as c_int,
                if st.connectable { 1 } else { 0 } as c_int,
                if st.connected { 1 } else { 0 } as c_int,
                st.conn_count as c_ulong,
                st.conn_events as c_ulong,
                st.conn_rx_pkts as c_ulong,
                st.conn_tx_pkts as c_ulong,
                st.gatt_rx as c_ulong,
                st.gatt_tx as c_ulong,
                st.adv_events as c_ulong,
                st.scan_pkts as c_ulong,
                st.scan_devs as c_ulong,
                st.tx_irq as c_ulong,
                st.rx_irq as c_ulong,
                st.end_irq as c_ulong,
                st.skip_irq as c_ulong,
                st.err_irq as c_ulong,
                st.last_err_stat as c_ulong,
                st.last_fsm_err as c_ulong,
            );
        } else if strcmp(argv[1], c"init".as_ptr()) == 0 {
            let err = openmac_ble::openmac_ble_init();
            printf(c"ble init: %d\n".as_ptr(), err as c_int);
        } else if strcmp(argv[1], c"adv".as_ptr()) == 0 && argc >= 3 {
            if strcmp(argv[2], c"on".as_ptr()) == 0 {
                let name = if argc >= 4 { argv[3] } else { ptr::null() };
                let err = openmac_ble::openmac_ble_adv_start(name);
                printf(c"ble adv on: %d\n".as_ptr(), err as c_int);
            } else if strcmp(argv[2], c"off".as_ptr()) == 0 {
                openmac_ble::openmac_ble_adv_stop();
                printf(c"ble adv off: ok\n".as_ptr());
            } else {
                printf(c"usage: ble adv on [name] | off\n".as_ptr());
            }
        } else if strcmp(argv[1], c"scan".as_ptr()) == 0 && argc >= 3 {
            if strcmp(argv[2], c"on".as_ptr()) == 0 {
                let err = openmac_ble::openmac_ble_scan_start();
                printf(c"ble scan on: %d\n".as_ptr(), err as c_int);
            } else if strcmp(argv[2], c"off".as_ptr()) == 0 {
                openmac_ble::openmac_ble_scan_stop();
                printf(c"ble scan off: ok\n".as_ptr());
            } else if strcmp(argv[2], c"list".as_ptr()) == 0 {
                let mut entries = [openmac_ble::BleScanEntry::default(); openmac_ble::MAX_SCAN_DEVICES];
                let n = openmac_ble::openmac_ble_scan_snapshot(entries.as_mut_ptr(), entries.len());
                printf(c"ble scan: %u devices\n".as_ptr(), n as c_uint);
                for entry in entries.iter().take(n) {
                    let mut name_c = [0 as c_char; openmac_ble::MAX_SCAN_NAME_LEN + 1];
                    let nlen = (entry.name_len as usize).min(openmac_ble::MAX_SCAN_NAME_LEN);
                    for j in 0..nlen {
                        let b = entry.name[j];
                        name_c[j] = if (0x20..=0x7e).contains(&b) { b as c_char } else { b'?' as c_char };
                    }
                    printf(
                        c"  %02x:%02x:%02x:%02x:%02x:%02x (%s) rssi=%d ch=%u pdu=%u cnt=%lu name=\"%s\"\n"
                            .as_ptr(),
                        entry.addr[0] as c_uint,
                        entry.addr[1] as c_uint,
                        entry.addr[2] as c_uint,
                        entry.addr[3] as c_uint,
                        entry.addr[4] as c_uint,
                        entry.addr[5] as c_uint,
                        if entry.addr_random { c"rnd".as_ptr() } else { c"pub".as_ptr() },
                        entry.rssi as c_int,
                        entry.channel as c_uint,
                        entry.pdu_type as c_uint,
                        entry.count as c_ulong,
                        name_c.as_ptr(),
                    );
                }
            } else {
                printf(c"usage: ble scan on | off | list\n".as_ptr());
            }
        } else if strcmp(argv[1], c"gatt".as_ptr()) == 0 && argc >= 3 {
            if strcmp(argv[2], c"on".as_ptr()) == 0 {
                let name = if argc >= 4 { argv[3] } else { ptr::null() };
                let err = openmac_ble::openmac_ble_gatt_start(name);
                printf(c"ble gatt on: %d\n".as_ptr(), err as c_int);
            } else if strcmp(argv[2], c"off".as_ptr()) == 0 {
                openmac_ble::openmac_ble_gatt_stop();
                printf(c"ble gatt off: ok\n".as_ptr());
            } else {
                printf(c"usage: ble gatt on [name] | off\n".as_ptr());
            }
        } else if strcmp(argv[1], c"notify".as_ptr()) == 0 && argc >= 3 {
            let err = openmac_ble::openmac_ble_gatt_notify(argv[2]);
            printf(c"ble notify: %d\n".as_ptr(), err as c_int);
        } else {
            printf(c"usage: ble status | init | adv on [name] | adv off | gatt on [name] | gatt off | notify <text> | scan on | scan off | scan list\n".as_ptr());
        }
    }

    /// Surface a non-zero `openmac-sdr` return code to the CLI operator. The
    /// runtime normally prints a detailed reason already; this guarantees a
    /// failed command is never silent at the CLI boundary.
    #[allow(dead_code)]
    #[inline]
    unsafe fn sdr_rc(name: *const c_char, rc: c_int) {
        if rc != 0 {
            printf(c"sdr: %s failed (rc=%d)\n".as_ptr(), name, rc);
        }
    }

    #[inline(never)]
    unsafe fn cli_handle_sdr(argc: usize, argv: &[*mut c_char]) {
        #[cfg(all(target_arch = "xtensa", openmac_target_esp32s3))]
        {
            use openmac_sdr::runtime;
            if argc < 2 || strcmp(argv[1], c"status".as_ptr()) == 0 {
                runtime::openmac_sdr_print_status();
            } else if strcmp(argv[1], c"freq".as_ptr()) == 0 && argc >= 3 {
                let mhz = atoi(argv[2]).max(0) as u32;
                sdr_rc(c"freq".as_ptr(), runtime::openmac_sdr_set_freq(mhz));
            } else if strcmp(argv[1], c"sdm".as_ptr()) == 0 && argc >= 3 {
                let mut hz = 0u64;
                let mut p = argv[2];
                while *p != 0 {
                    let b = *p as u8;
                    if b.is_ascii_digit() {
                        hz = hz.saturating_mul(10).saturating_add((b - b'0') as u64);
                    } else {
                        break;
                    }
                    p = p.add(1);
                }
                sdr_rc(c"sdm".as_ptr(), runtime::openmac_sdr_set_sdm_hz(hz));
            } else if strcmp(argv[1], c"fofs".as_ptr()) == 0 && argc >= 3 {
                runtime::openmac_sdr_set_fofs(atoi(argv[2]));
            } else if strcmp(argv[1], c"gain".as_ptr()) == 0 && argc >= 3 {
                if strcmp(argv[2], c"auto".as_ptr()) == 0 {
                    sdr_rc(c"gain auto".as_ptr(), runtime::openmac_sdr_set_gain(true, 40));
                } else {
                    sdr_rc(
                        c"gain".as_ptr(),
                        runtime::openmac_sdr_set_gain(false, atoi(argv[2]).clamp(0, 82) as u8),
                    );
                }
            } else if strcmp(argv[1], c"bw".as_ptr()) == 0 && argc >= 3 {
                sdr_rc(c"bw".as_ptr(), runtime::openmac_sdr_set_bw(atoi(argv[2]).max(0) as u32));
            } else if strcmp(argv[1], c"cap".as_ptr()) == 0 {
                let n = if argc >= 3 { atoi(argv[2]).max(256) as usize } else { 1024 };
                let r = if argc >= 4 { atoi(argv[3]).max(0) as u8 } else { 0 };
                sdr_rc(c"cap".as_ptr(), runtime::openmac_sdr_capture_and_report(n, r, false));
            } else if strcmp(argv[1], c"spec".as_ptr()) == 0 {
                let n = if argc >= 3 { atoi(argv[2]).max(256) as usize } else { 1024 };
                let r = if argc >= 4 { atoi(argv[3]).max(0) as u8 } else { 0 };
                sdr_rc(c"spec".as_ptr(), runtime::openmac_sdr_capture_and_report(n, r, true));
            } else if strcmp(argv[1], c"lte".as_ptr()) == 0 && argc >= 3 {
                let dur = if argc >= 4 { atoi(argv[3]).max(0) as u32 } else { 0 };
                sdr_rc(
                    c"lte".as_ptr(),
                    runtime::openmac_sdr_lte_scan(atoi(argv[2]).max(0) as u32, dur),
                );
            } else if strcmp(argv[1], c"ring".as_ptr()) == 0 {
                let dur = if argc >= 3 { atoi(argv[2]).max(2) as u32 } else { 20 };
                sdr_rc(c"ring".as_ptr(), runtime::openmac_sdr_ring_test(dur));
            } else if strcmp(argv[1], c"ctdo".as_ptr()) == 0 {
                if argc >= 3 && strcmp(argv[2], c"apply".as_ptr()) == 0 {
                    sdr_rc(c"ctdo apply".as_ptr(), runtime::openmac_sdr_ctdo_apply());
                } else {
                    runtime::openmac_sdr_print_status();
                }
            } else if strcmp(argv[1], c"vco".as_ptr()) == 0 {
                sdr_rc(c"vco".as_ptr(), runtime::openmac_sdr_vco_sweep());
            } else if strcmp(argv[1], c"tx".as_ptr()) == 0 && argc >= 3 {
                #[cfg(feature = "tx-lab")]
                {
                    if strcmp(argv[2], c"status".as_ptr()) == 0 {
                        runtime::openmac_sdr_tx_status();
                    } else if strcmp(argv[2], c"stop".as_ptr()) == 0 {
                        sdr_rc(c"tx stop".as_ptr(), runtime::openmac_sdr_tx_abort());
                    } else if strcmp(argv[2], c"permit".as_ptr()) == 0 {
                        if argc == 3 || (argc >= 4 && strcmp(argv[3], c"show".as_ptr()) == 0) {
                            runtime::openmac_sdr_tx_permit_show();
                        } else if argc >= 4 && strcmp(argv[3], c"revoke".as_ptr()) == 0 {
                            sdr_rc(c"tx permit revoke".as_ptr(), runtime::openmac_sdr_tx_permit(0, 0, 0, 0, 0));
                        } else if argc >= 7 {
                            let e = atoi(argv[3]) != 0;
                            let s = atoi(argv[4]) != 0;
                            let a = atoi(argv[5]) != 0;
                            let k = atoi(argv[6]) != 0;
                            let p = if argc >= 8 { atoi(argv[7]) != 0 } else { false };
                            sdr_rc(
                                c"tx permit".as_ptr(),
                                runtime::openmac_sdr_tx_permit(
                                    e as c_int,
                                    s as c_int,
                                    a as c_int,
                                    k as c_int,
                                    p as c_int,
                                ),
                            );
                        } else {
                            printf(c"usage: sdr tx permit show | revoke | <explicit> <shielded> <authorised> <ack> [allow_power]\n".as_ptr());
                        }
                    } else if strcmp(argv[2], c"cw".as_ptr()) == 0 && argc >= 6 {
                        let f = atoi(argv[3]).max(0) as u32;
                        let t = atoi(argv[4]) as i32;
                        let a = atoi(argv[5]).clamp(0, 511) as i16;
                        let step = if argc >= 7 { atoi(argv[6]).clamp(0, 17) as u8 } else { 0 };
                        let r = if argc >= 8 { atoi(argv[7]).max(0) as u8 } else { 0 };
                        sdr_rc(c"tx cw".as_ptr(), runtime::openmac_sdr_tx_cw(f, t, a, step, r));
                    } else if strcmp(argv[2], c"twotone".as_ptr()) == 0 && argc >= 7 {
                        let f = atoi(argv[3]).max(0) as u32;
                        let t1 = atoi(argv[4]) as i32;
                        let t2 = atoi(argv[5]) as i32;
                        let a = atoi(argv[6]).clamp(0, 511) as i16;
                        let step = if argc >= 8 { atoi(argv[7]).clamp(0, 17) as u8 } else { 0 };
                        let r = if argc >= 9 { atoi(argv[8]).max(0) as u8 } else { 0 };
                        sdr_rc(
                            c"tx twotone".as_ptr(),
                            runtime::openmac_sdr_tx_twotone(f, t1, t2, a, step, r),
                        );
                    } else {
                        printf(c"usage: sdr tx status | stop | permit show|revoke|<e> <s> <a> <k> [p] | cw <mhz> <tone_hz> <amp> [step 0..17] [rate 0=80M|1=40M] | twotone <mhz> <t1> <t2> <amp> [step 0..17] [rate 0=80M|1=40M]\n".as_ptr());
                    }
                }
                #[cfg(not(feature = "tx-lab"))]
                {
                    let _ = (argc, argv);
                    printf(c"sdr tx: disabled (rebuild openmac-app with feature tx-lab)\n".as_ptr());
                }
            } else if strcmp(argv[1], c"probe".as_ptr()) == 0 && argc >= 3 {
                if strcmp(argv[2], c"regs".as_ptr()) == 0 {
                    runtime::openmac_sdr_probe_regs();
                } else if strcmp(argv[2], c"lanes".as_ptr()) == 0 {
                    sdr_rc(c"probe lanes".as_ptr(), runtime::openmac_sdr_probe_lanes());
                } else if strcmp(argv[2], c"ctrl".as_ptr()) == 0 {
                    sdr_rc(c"probe ctrl".as_ptr(), runtime::openmac_sdr_probe_ctrl());
                } else if strcmp(argv[2], c"coex".as_ptr()) == 0 {
                    sdr_rc(c"probe coex".as_ptr(), runtime::openmac_sdr_probe_coex());
                } else if strcmp(argv[2], c"deep".as_ptr()) == 0 {
                    sdr_rc(c"probe deep".as_ptr(), runtime::openmac_sdr_probe_deep());
                } else {
                    printf(c"usage: sdr probe regs | lanes | ctrl | coex | deep\n".as_ptr());
                }
            } else {
                printf(c"usage: sdr status | freq <mhz> | sdm <hz> | fofs <khz> | gain auto|<idx> | bw <mhz>|0 | cap [n] [rate] | spec [n] [rate] | lte <mhz> | ctdo [apply] | vco | probe regs|lanes|ctrl|coex|deep | tx status|stop|permit show|revoke|<e> <s> <a> <k> [p] | tx cw <mhz> <tone> <amp> [step] [rate] | tx twotone <mhz> <t1> <t2> <amp> [step] [rate]\n".as_ptr());
            }
        }
        #[cfg(not(all(target_arch = "xtensa", openmac_target_esp32s3)))]
        {
            let _ = (argc, argv);
            printf(c"sdr: ESP32-S3 target only\n".as_ptr());
        }
    }

    #[inline(never)]
    unsafe fn cli_print_hwccmp_stats(prefix: *const c_char) {
        extern "C" {
            fn rs_crypto_aes_ccm_hw_stats(ok: *mut u32, unsupported: *mut u32, err: *mut u32);
        }
        let (mut ok, mut unsup, mut err) = (0u32, 0u32, 0u32);
        rs_crypto_aes_ccm_hw_stats(&mut ok, &mut unsup, &mut err);
        printf(
            c"%s hw_ccm ok=%lu unsup=%lu err=%lu\n".as_ptr(),
            prefix,
            ok as c_ulong,
            unsup as c_ulong,
            err as c_ulong,
        );
    }

    #[inline(never)]
    /// `crypto hwccmp` — on-target correctness + cold/warm timing gate for the
    /// direct MMIO hardware CCM path: encrypts the same inputs through software
    /// and hardware across edge sizes + misaligned offsets (e.g. QoS Data +2 B),
    /// byte-compares ciphertext+tag, cross-decrypts both ways, checks tamper
    /// rejection + oversized-AAD software fallback, and benchmarks a 10x warm
    /// loop at 1460 B alongside cumulative `hw_ccm` dispatch counters.
    unsafe fn cli_handle_hwccmp() {
        extern "C" {
            fn rs_crypto_aes_ccm_encrypt(
                key: *const u8,
                nonce: *const u8,
                nonce_len: usize,
                aad: *const u8,
                aad_len: usize,
                plain: *const u8,
                plain_len: usize,
                cipher_out: *mut u8,
                tag_out: *mut u8,
                tag_len: usize,
            ) -> c_int;
            fn rs_crypto_aes_ccm_decrypt(
                key: *const u8,
                nonce: *const u8,
                nonce_len: usize,
                aad: *const u8,
                aad_len: usize,
                cipher: *const u8,
                cipher_len: usize,
                tag: *const u8,
                tag_len: usize,
                plain_out: *mut u8,
            ) -> c_int;
            fn rs_crypto_aes_ccm_encrypt_sw(
                key: *const u8,
                nonce: *const u8,
                nonce_len: usize,
                aad: *const u8,
                aad_len: usize,
                plain: *const u8,
                plain_len: usize,
                cipher_out: *mut u8,
                tag_out: *mut u8,
                tag_len: usize,
            ) -> c_int;
            fn rs_crypto_aes_ccm_decrypt_sw(
                key: *const u8,
                nonce: *const u8,
                nonce_len: usize,
                aad: *const u8,
                aad_len: usize,
                cipher: *const u8,
                cipher_len: usize,
                tag: *const u8,
                tag_len: usize,
                plain_out: *mut u8,
            ) -> c_int;
            fn rs_crypto_aes_ccm_encrypt_hw(
                key: *const u8,
                nonce: *const u8,
                nonce_len: usize,
                aad: *const u8,
                aad_len: usize,
                plain: *const u8,
                plain_len: usize,
                cipher_out: *mut u8,
                tag_out: *mut u8,
                tag_len: usize,
            ) -> c_int;
            fn rs_crypto_aes_ccm_decrypt_hw(
                key: *const u8,
                nonce: *const u8,
                nonce_len: usize,
                aad: *const u8,
                aad_len: usize,
                cipher: *const u8,
                cipher_len: usize,
                tag: *const u8,
                tag_len: usize,
                plain_out: *mut u8,
            ) -> c_int;
            fn rs_crypto_aes_ccm_hw_stats(ok: *mut u32, unsupported: *mut u32, err: *mut u32);
            fn heap_caps_calloc(n: usize, size: usize, caps: u32) -> *mut c_void;
        }

        #[repr(C, align(4))]
        struct HwccmpScratch {
            plain: [u8; 1608],
            cipher_a: [u8; 1664],
            cipher_b: [u8; 1664],
            rt1: [u8; 1664],
            rt2: [u8; 1664],
        }

        fn eq(a: &[u8], b: &[u8]) -> bool {
            a.len() == b.len() && a.iter().zip(b.iter()).all(|(x, y)| x == y)
        }

        fn is_zero(a: &[u8]) -> bool {
            a.iter().all(|&x| x == 0)
        }

        // MALLOC_CAP_INTERNAL (1<<11) | MALLOC_CAP_8BIT (1<<2) = 0x804 so self-test
        // neither overflows `openmac_cli`'s 5 KiB stack nor conflates bench numbers
        // with external-RAM heap placement.
        let mut scratch_ptr =
            heap_caps_calloc(1, mem::size_of::<HwccmpScratch>(), 0x804) as *mut HwccmpScratch;
        let in_dram = !scratch_ptr.is_null();
        if scratch_ptr.is_null() {
            scratch_ptr = calloc(1, mem::size_of::<HwccmpScratch>()) as *mut HwccmpScratch;
        }
        if scratch_ptr.is_null() {
            printf(c"hwccmp: out of memory\n".as_ptr());
            return;
        }
        let sc = &mut *scratch_ptr;

        let (mut ok0, mut unsup0, mut err0) = (0u32, 0u32, 0u32);
        rs_crypto_aes_ccm_hw_stats(&mut ok0, &mut unsup0, &mut err0);

        let key: [u8; 16] = [0x33; 16];
        let mut nonce = [0u8; 13];
        for (i, b) in nonce.iter_mut().enumerate() {
            *b = 0x50 + i as u8;
        }
        let mut aad = [0u8; 30];
        for (i, b) in aad.iter_mut().enumerate() {
            *b = (0x10 + i as u8) ^ 0x5a;
        }
        let tag_len = 8usize;

        let mut tag_a = [0u8; 8];
        let mut tag_b = [0u8; 8];
        for (i, b) in sc.plain.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(7).wrapping_add(3);
        }

        let mut all_ok = true;
        // Primary size sweep (22 B 2-addr AAD) — first call at 64 B captures cold HW entry.
        for &size in [64usize, 100, 1460].iter() {
            let t0 = bindings::esp_timer_get_time();
            let rc_sw = rs_crypto_aes_ccm_encrypt_sw(
                key.as_ptr(), nonce.as_ptr(), 13, aad.as_ptr(), 22,
                sc.plain.as_ptr(), size, sc.cipher_a.as_mut_ptr(), tag_a.as_mut_ptr(), tag_len,
            );
            let t1 = bindings::esp_timer_get_time();
            let t2 = bindings::esp_timer_get_time();
            let rc_hw = rs_crypto_aes_ccm_encrypt_hw(
                key.as_ptr(), nonce.as_ptr(), 13, aad.as_ptr(), 22,
                sc.plain.as_ptr(), size, sc.cipher_b.as_mut_ptr(), tag_b.as_mut_ptr(), tag_len,
            );
            let t3 = bindings::esp_timer_get_time();

            let mut ok = rc_sw == 0 && rc_hw == 0;
            ok &= eq(&sc.cipher_a[..size], &sc.cipher_b[..size]);
            ok &= eq(&tag_a[..], &tag_b[..]);

            // Cross-decrypt: software over hardware output, hardware over
            // software output; both must recover the plaintext.
            let rc_d1 = rs_crypto_aes_ccm_decrypt_sw(
                key.as_ptr(), nonce.as_ptr(), 13, aad.as_ptr(), 22,
                sc.cipher_b.as_ptr(), size, tag_b.as_ptr(), tag_len, sc.rt1.as_mut_ptr(),
            );
            let t4 = bindings::esp_timer_get_time();
            let rc_d2 = rs_crypto_aes_ccm_decrypt_hw(
                key.as_ptr(), nonce.as_ptr(), 13, aad.as_ptr(), 22,
                sc.cipher_a.as_ptr(), size, tag_a.as_ptr(), tag_len, sc.rt2.as_mut_ptr(),
            );
            let t5 = bindings::esp_timer_get_time();
            ok &= rc_d1 == 0 && rc_d2 == 0;
            ok &= eq(&sc.rt1[..size], &sc.plain[..size]);
            ok &= eq(&sc.rt2[..size], &sc.plain[..size]);

            // Tamper: flipping a tag bit must be rejected and zeroise plain_out.
            let mut bad_tag = tag_b;
            bad_tag[0] ^= 0x01;
            sc.rt2[0] = 0xAA;
            let rc_tamper = rs_crypto_aes_ccm_decrypt_hw(
                key.as_ptr(), nonce.as_ptr(), 13, aad.as_ptr(), 22,
                sc.cipher_b.as_ptr(), size, bad_tag.as_ptr(), tag_len, sc.rt2.as_mut_ptr(),
            );
            ok &= rc_tamper == -3 && is_zero(&sc.rt2[..size]);

            all_ok &= ok;
            printf(
                c"hwccmp size=%4d enc_sw=%dus enc_hw=%dus dec_hw=%dus rc=%d/%d ok=%d (dram=%d)\n".as_ptr(),
                size as c_int,
                (t1 - t0) as c_int,
                (t3 - t2) as c_int,
                (t5 - t4) as c_int,
                rc_sw,
                rc_hw,
                ok as c_int,
                in_dram as c_int,
            );
        }

        // Edge-case + misaligned (+1/+2/+3, incl. QoS Data offset +2 & 4-addr 30 B AAD) sweep.
        for mis in 0..4usize {
            for &size in [0usize, 1, 15, 16, 17, 63].iter() {
                let rc_sw = rs_crypto_aes_ccm_encrypt_sw(
                    key.as_ptr(), nonce.as_ptr(), 13, aad.as_ptr(), 30,
                    sc.plain.as_ptr().add(mis), size, sc.cipher_a.as_mut_ptr().add(mis),
                    tag_a.as_mut_ptr(), tag_len,
                );
                let rc_hw = rs_crypto_aes_ccm_encrypt_hw(
                    key.as_ptr(), nonce.as_ptr(), 13, aad.as_ptr(), 30,
                    sc.plain.as_ptr().add(mis), size, sc.cipher_b.as_mut_ptr().add(mis),
                    tag_b.as_mut_ptr(), tag_len,
                );
                let rc_dhw = rs_crypto_aes_ccm_decrypt_hw(
                    key.as_ptr(), nonce.as_ptr(), 13, aad.as_ptr(), 30,
                    sc.cipher_b.as_ptr().add(mis), size, tag_b.as_ptr(), tag_len,
                    sc.rt2.as_mut_ptr().add(mis),
                );
                all_ok &= rc_sw == 0
                    && rc_hw == 0
                    && rc_dhw == 0
                    && eq(&sc.cipher_a[mis..mis + size], &sc.cipher_b[mis..mis + size])
                    && eq(&tag_a[..], &tag_b[..])
                    && eq(&sc.rt2[mis..mis + size], &sc.plain[mis..mis + size]);
            }
        }

        // Verify dispatcher fallback on oversized AAD (48 B > HW_MAX_AAD = 46 B -> -4 on _hw, 0 via dispatcher).
        let big_aad = [0x77u8; 48];
        let rc_unsup = rs_crypto_aes_ccm_encrypt_hw(
            key.as_ptr(), nonce.as_ptr(), 13, big_aad.as_ptr(), big_aad.len(),
            sc.plain.as_ptr(), 32, sc.cipher_b.as_mut_ptr(), tag_b.as_mut_ptr(), tag_len,
        );
        let rc_disp_e = rs_crypto_aes_ccm_encrypt(
            key.as_ptr(), nonce.as_ptr(), 13, big_aad.as_ptr(), big_aad.len(),
            sc.plain.as_ptr(), 32, sc.cipher_b.as_mut_ptr(), tag_b.as_mut_ptr(), tag_len,
        );
        let rc_disp_d = rs_crypto_aes_ccm_decrypt(
            key.as_ptr(), nonce.as_ptr(), 13, big_aad.as_ptr(), big_aad.len(),
            sc.cipher_b.as_ptr(), 32, tag_b.as_ptr(), tag_len, sc.rt2.as_mut_ptr(),
        );
        all_ok &= rc_unsup == -4 && rc_disp_e == 0 && rc_disp_d == 0 && eq(&sc.rt2[..32], &sc.plain[..32]);

        // 10x warm loop at 1460 B (iter 0 = first-in-loop, iters 1..=10 = 10x warm stats).
        const BENCH_LEN: usize = 1460;
        const WARM_ITERS: usize = 10;
        let (mut enc_hw_cold, mut dec_hw_cold, mut enc_sw_cold, mut dec_sw_cold) = (0i64, 0i64, 0i64, 0i64);
        let (mut enc_hw_sum, mut enc_hw_min, mut enc_hw_max) = (0i64, i64::MAX, 0i64);
        let (mut dec_hw_sum, mut dec_hw_min, mut dec_hw_max) = (0i64, i64::MAX, 0i64);
        let (mut enc_sw_sum, mut enc_sw_min, mut enc_sw_max) = (0i64, i64::MAX, 0i64);
        let (mut dec_sw_sum, mut dec_sw_min, mut dec_sw_max) = (0i64, i64::MAX, 0i64);

        for iter in 0..=WARM_ITERS {
            let t0 = bindings::esp_timer_get_time();
            let r_eh = rs_crypto_aes_ccm_encrypt_hw(
                key.as_ptr(), nonce.as_ptr(), 13, aad.as_ptr(), 22,
                sc.plain.as_ptr().add(2), BENCH_LEN, sc.cipher_b.as_mut_ptr().add(2),
                tag_b.as_mut_ptr(), tag_len,
            );
            let t1 = bindings::esp_timer_get_time();
            let r_dh = rs_crypto_aes_ccm_decrypt_hw(
                key.as_ptr(), nonce.as_ptr(), 13, aad.as_ptr(), 22,
                sc.cipher_b.as_ptr().add(2), BENCH_LEN, tag_b.as_ptr(), tag_len,
                sc.rt2.as_mut_ptr(),
            );
            let t2 = bindings::esp_timer_get_time();
            let r_es = rs_crypto_aes_ccm_encrypt_sw(
                key.as_ptr(), nonce.as_ptr(), 13, aad.as_ptr(), 22,
                sc.plain.as_ptr().add(2), BENCH_LEN, sc.cipher_a.as_mut_ptr().add(2),
                tag_a.as_mut_ptr(), tag_len,
            );
            let t3 = bindings::esp_timer_get_time();
            let r_ds = rs_crypto_aes_ccm_decrypt_sw(
                key.as_ptr(), nonce.as_ptr(), 13, aad.as_ptr(), 22,
                sc.cipher_a.as_ptr().add(2), BENCH_LEN, tag_a.as_ptr(), tag_len,
                sc.rt1.as_mut_ptr(),
            );
            let t4 = bindings::esp_timer_get_time();

            all_ok &= r_eh == 0 && r_dh == 0 && r_es == 0 && r_ds == 0;
            let (deh, ddh, des, dds) = (t1 - t0, t2 - t1, t3 - t2, t4 - t3);
            if iter == 0 {
                enc_hw_cold = deh;
                dec_hw_cold = ddh;
                enc_sw_cold = des;
                dec_sw_cold = dds;
            } else {
                enc_hw_sum += deh;
                enc_hw_min = enc_hw_min.min(deh);
                enc_hw_max = enc_hw_max.max(deh);
                dec_hw_sum += ddh;
                dec_hw_min = dec_hw_min.min(ddh);
                dec_hw_max = dec_hw_max.max(ddh);
                enc_sw_sum += des;
                enc_sw_min = enc_sw_min.min(des);
                enc_sw_max = enc_sw_max.max(des);
                dec_sw_sum += dds;
                dec_sw_min = dec_sw_min.min(dds);
                dec_sw_max = dec_sw_max.max(dds);
            }
        }

        free(scratch_ptr as *mut c_void);

        let (mut ok1, mut unsup1, mut err1) = (0u32, 0u32, 0u32);
        rs_crypto_aes_ccm_hw_stats(&mut ok1, &mut unsup1, &mut err1);

        printf(
            c"hwccmp 1460B 10x: enc_hw cold=%dus warm=%d/%d/%dus | dec_hw cold=%dus warm=%d/%d/%dus\n"
                .as_ptr(),
            enc_hw_cold as c_int,
            (enc_hw_sum / WARM_ITERS as i64) as c_int,
            enc_hw_min as c_int,
            enc_hw_max as c_int,
            dec_hw_cold as c_int,
            (dec_hw_sum / WARM_ITERS as i64) as c_int,
            dec_hw_min as c_int,
            dec_hw_max as c_int,
        );
        printf(
            c"hwccmp 1460B 10x: enc_sw cold=%dus warm=%d/%d/%dus | dec_sw cold=%dus warm=%d/%d/%dus\n"
                .as_ptr(),
            enc_sw_cold as c_int,
            (enc_sw_sum / WARM_ITERS as i64) as c_int,
            enc_sw_min as c_int,
            enc_sw_max as c_int,
            dec_sw_cold as c_int,
            (dec_sw_sum / WARM_ITERS as i64) as c_int,
            dec_sw_min as c_int,
            dec_sw_max as c_int,
        );
        printf(
            c"hwccmp stats: before=%lu/%lu/%lu after=%lu/%lu/%lu delta=%lu/%lu/%lu\n".as_ptr(),
            ok0 as c_ulong,
            unsup0 as c_ulong,
            err0 as c_ulong,
            ok1 as c_ulong,
            unsup1 as c_ulong,
            err1 as c_ulong,
            ok1.wrapping_sub(ok0) as c_ulong,
            unsup1.wrapping_sub(unsup0) as c_ulong,
            err1.wrapping_sub(err0) as c_ulong,
        );
        printf(
            c"hwccmp verdict: %s\n".as_ptr(),
            if all_ok { c"PASS" } else { c"FAIL" }.as_ptr() as *const c_char,
        );
    }

    unsafe fn cli_handle_scan(argc: usize, argv: &[*mut c_char]) {
        let mut sc: bindings::wifi_scan_config_t = mem::zeroed();
        sc.scan_type = bindings::wifi_scan_type_t_WIFI_SCAN_TYPE_ACTIVE;
        if argc >= 2 {
            let ch = atoi(argv[1]);
            if !(1..=14).contains(&ch) {
                printf(c"scan: channel must be 1..=14\n".as_ptr());
                return;
            }
            sc.channel = ch as u8;
        }
        let err = esp_wifi_scan_start(&sc, true);
        if err == bindings::APP_ESP_OK {
            let mut n: u16 = 16;
            let mut recs: [bindings::wifi_ap_record_t; 16] = mem::zeroed();
            if esp_wifi_scan_get_ap_records(&mut n, recs.as_mut_ptr()) == bindings::APP_ESP_OK {
                printf(c"scan results (%u):\n".as_ptr(), n as c_uint);
                for i in 0..(n as usize) {
                    let r = &recs[i];
                    printf(
                        c"  [%u] ch=%2u rssi=%4d auth=%d ht40=%d ssid=%s (%02x:%02x:%02x:%02x:%02x:%02x)\n"
                            .as_ptr(),
                        i as c_uint,
                        r.primary as c_uint,
                        r.rssi as c_int,
                        r.authmode as c_int,
                        if r.bandwidth == bindings::wifi_bandwidth_t_WIFI_BW_HT40 {
                            1
                        } else {
                            0
                        },
                        r.ssid.as_ptr() as *const c_char,
                        r.bssid[0] as c_uint,
                        r.bssid[1] as c_uint,
                        r.bssid[2] as c_uint,
                        r.bssid[3] as c_uint,
                        r.bssid[4] as c_uint,
                        r.bssid[5] as c_uint,
                    );
                }
            }
        } else {
            printf(
                c"scan failed: %s\n".as_ptr(),
                bindings::esp_err_to_name(err),
            );
        }
    }

    unsafe fn cli_handle_line(line: *mut c_char) {
        let mut argv = [ptr::null_mut(); 12];
        let argc = split_args(line, &mut argv);
        if argc == 0 {
            return;
        }
        let mut argv8 = [ptr::null_mut(); 8];
        argv8.copy_from_slice(&argv[..8]);
        let argc8 = argc.min(8);

        if strcmp(argv[0], c"help".as_ptr()) == 0 {
            cli_print_help();
        } else if strcmp(argv[0], c"status".as_ptr()) == 0 {
            cli_handle_status();
        } else if strcmp(argv[0], c"mac".as_ptr()) == 0 {
            let mut m1 = [0u8; 6];
            let mut m2 = [0u8; 6];
            let _ = esp_wifi_get_mac(bindings::wifi_interface_t_WIFI_IF_STA, m1.as_mut_ptr());
            let _ = esp_wifi_get_mac(bindings::wifi_interface_t_WIFI_IF_AP, m2.as_mut_ptr());
            printf(
                c"sta/mesh=%02x:%02x:%02x:%02x:%02x:%02x ap=%02x:%02x:%02x:%02x:%02x:%02x\n"
                    .as_ptr(),
                m1[0] as c_uint, m1[1] as c_uint, m1[2] as c_uint,
                m1[3] as c_uint, m1[4] as c_uint, m1[5] as c_uint,
                m2[0] as c_uint, m2[1] as c_uint, m2[2] as c_uint,
                m2[3] as c_uint, m2[4] as c_uint, m2[5] as c_uint,
            );
        } else if strcmp(argv[0], c"mode".as_ptr()) == 0 && argc >= 2 {
            if strcmp(argv[1], c"mesh".as_ptr()) == 0 {
                let mut mesh_ch = sdkconfig::CONFIG_OPENMAC_MESH_CHANNEL as u8;
                if argc >= 3 {
                    let parsed_ch = atoi(argv[2]);
                    if !(1..=13).contains(&parsed_ch) {
                        printf(c"invalid mesh channel: %s\n".as_ptr(), argv[2]);
                        return;
                    }
                    mesh_ch = parsed_ch as u8;
                }
                let mesh_sec = if sdkconfig::CONFIG_OPENMAC_HT40_ENABLE {
                    if mesh_ch <= 9 {
                        bindings::wifi_second_chan_t_WIFI_SECOND_CHAN_ABOVE
                    } else {
                        bindings::wifi_second_chan_t_WIFI_SECOND_CHAN_BELOW
                    }
                } else {
                    bindings::wifi_second_chan_t_WIFI_SECOND_CHAN_NONE
                };
                let _ = esp_wifi_stop();
                openmac_netif_set_mesh_active(true);
                let _ = esp_wifi_set_channel(mesh_ch, mesh_sec);
                let _ = openmac_wifi_set_mesh_mode(ptr::null(), ptr::null(), false);
                let _ = esp_wifi_start();
            } else if strcmp(argv[1], c"sta".as_ptr()) == 0
                || strcmp(argv[1], c"ap".as_ptr()) == 0
                || strcmp(argv[1], c"apsta".as_ptr()) == 0
            {
                let target = if strcmp(argv[1], c"ap".as_ptr()) == 0 {
                    bindings::wifi_mode_t_WIFI_MODE_AP
                } else if strcmp(argv[1], c"apsta".as_ptr()) == 0 {
                    bindings::wifi_mode_t_WIFI_MODE_APSTA
                } else {
                    bindings::wifi_mode_t_WIFI_MODE_STA
                };
                let _ = esp_wifi_stop();
                openmac_netif_set_mesh_active(false);
                // Explicit CLI request: bypass the mesh_locked guard in
                // esp_wifi_set_mode (which exists to protect running meshes from
                // generic ESPHome/IDF callers) so the runtime performs a real
                // stop/reinit/start transition instead of silently staying in
                // mesh mode with its VIFs torn down underneath it.
                let _ = openmac_wifi_set_runtime_mode(target);
                let _ = esp_wifi_start();
            } else {
                printf(c"unknown mode: %s\n".as_ptr(), argv[1]);
            }
        } else if strcmp(argv[0], c"start".as_ptr()) == 0 {
            let _ = esp_wifi_start();
        } else if strcmp(argv[0], c"stop".as_ptr()) == 0 {
            let _ = esp_wifi_stop();
        } else if strcmp(argv[0], c"sta".as_ptr()) == 0 && argc >= 2 {
            let mut cfg: bindings::wifi_config_t = mem::zeroed();
            copy_cstr_trunc(cfg.sta.ssid.as_mut_ptr(), cfg.sta.ssid.len(), argv[1]);
            if argc >= 3 && strcmp(argv[2], c"-".as_ptr()) != 0 {
                copy_cstr_trunc(
                    cfg.sta.password.as_mut_ptr(),
                    cfg.sta.password.len(),
                    argv[2],
                );
            }
            cfg.sta.pmf_cfg.capable = true;
            if argc >= 4 {
                cfg.sta.threshold.authmode = if strcmp(argv[3], c"open".as_ptr()) == 0 {
                    bindings::wifi_auth_mode_t_WIFI_AUTH_OPEN
                } else if strcmp(argv[3], c"wpa2".as_ptr()) == 0 {
                    bindings::wifi_auth_mode_t_WIFI_AUTH_WPA2_PSK
                } else if strcmp(argv[3], c"wpa3".as_ptr()) == 0 {
                    bindings::wifi_auth_mode_t_WIFI_AUTH_WPA3_PSK
                } else {
                    bindings::wifi_auth_mode_t_WIFI_AUTH_WPA_WPA2_PSK
                };
            }
            let err = esp_wifi_set_config(bindings::wifi_interface_t_WIFI_IF_STA, &mut cfg);
            // Wipe the PSK from the stack copy once the driver has it.
            for b in cfg.sta.password.iter_mut() {
                *b = 0;
            }
            printf(
                c"esp_wifi_set_config(STA): %s\n".as_ptr(),
                bindings::esp_err_to_name(err),
            );
        } else if strcmp(argv[0], c"connect".as_ptr()) == 0 {
            printf(
                c"esp_wifi_connect: %s\n".as_ptr(),
                bindings::esp_err_to_name(esp_wifi_connect()),
            );
        } else if strcmp(argv[0], c"disconnect".as_ptr()) == 0 {
            printf(
                c"esp_wifi_disconnect: %s\n".as_ptr(),
                bindings::esp_err_to_name(esp_wifi_disconnect()),
            );
        } else if strcmp(argv[0], c"ap".as_ptr()) == 0 && argc >= 2 {
            let mut cfg: bindings::wifi_config_t = mem::zeroed();
            copy_cstr_trunc(cfg.ap.ssid.as_mut_ptr(), cfg.ap.ssid.len(), argv[1]);
            cfg.ap.ssid_len = strlen(cfg.ap.ssid.as_ptr() as *const c_char) as u8;
            cfg.ap.max_connection = 8;
            cfg.ap.beacon_interval = 100;
            if argc >= 3 && strlen(argv[2]) >= 8 {
                copy_cstr_trunc(
                    cfg.ap.password.as_mut_ptr(),
                    cfg.ap.password.len(),
                    argv[2],
                );
                cfg.ap.authmode = bindings::wifi_auth_mode_t_WIFI_AUTH_WPA2_PSK;
            } else if argc >= 3 {
                // Never silently downgrade to an open network: the operator
                // asked for WPA2 and gave a passphrase WPA2 cannot use.
                printf(
                    c"ap: passphrase must be at least 8 characters for WPA2; refusing to create an OPEN network\n"
                        .as_ptr(),
                );
                return;
            } else {
                printf(
                    c"ap: no passphrase given; creating OPEN network\n".as_ptr(),
                );
                cfg.ap.authmode = bindings::wifi_auth_mode_t_WIFI_AUTH_OPEN;
            }
            let err = esp_wifi_set_config(bindings::wifi_interface_t_WIFI_IF_AP, &mut cfg);
            // Wipe the PSK from the stack copy once the driver has it.
            for b in cfg.ap.password.iter_mut() {
                *b = 0;
            }
            printf(
                c"esp_wifi_set_config(AP): %s\n".as_ptr(),
                bindings::esp_err_to_name(err),
            );
        } else if strcmp(argv[0], c"deauth".as_ptr()) == 0 {
            let aid: u16 = if argc >= 2 {
                let v = atoi(argv[1]);
                if v < 0 || v > u16::MAX as i32 {
                    printf(c"deauth: aid must be 0..=65535\n".as_ptr());
                    return;
                }
                v as u16
            } else {
                0
            };
            printf(
                c"esp_wifi_deauth_sta(%u): %s\n".as_ptr(),
                aid as c_uint,
                bindings::esp_err_to_name(esp_wifi_deauth_sta(aid)),
            );
        } else if strcmp(argv[0], c"static".as_ptr()) == 0 && argc >= 4 {
            // Bench fallback when the mesh uplink (and upstream DHCP) is
            // unreachable: pin the STA netif to a static address so the two
            // boards can still route over the AP bridge.
            let ok =
                crate::mac::device::openmac_netif_set_sta_static_ip(argv[1], argv[2], argv[3]);
            printf(
                c"static %s %s %s -> %d\n".as_ptr(),
                argv[1],
                argv[2],
                argv[3],
                ok as c_int,
            );
        } else if strcmp(argv[0], c"scan".as_ptr()) == 0 {
            cli_handle_scan(argc, &argv);
        } else if (strcmp(argv[0], c"chan".as_ptr()) == 0 || strcmp(argv[0], c"csa".as_ptr()) == 0)
            && argc >= 2
        {
            let ch_i = atoi(argv[1]);
            if !(1..=14).contains(&ch_i) {
                printf(c"chan/csa: channel must be 1..=14\n".as_ptr());
                return;
            }
            let ch = ch_i as u8;
            let mut sec = bindings::wifi_second_chan_t_WIFI_SECOND_CHAN_NONE;
            if argc >= 3 {
                if strcmp(argv[2], c"40+".as_ptr()) == 0 {
                    sec = bindings::wifi_second_chan_t_WIFI_SECOND_CHAN_ABOVE;
                } else if strcmp(argv[2], c"40-".as_ptr()) == 0 {
                    sec = bindings::wifi_second_chan_t_WIFI_SECOND_CHAN_BELOW;
                }
            }
            printf(
                c"%s(%u, %d): %s\n".as_ptr(),
                argv[0],
                ch as c_uint,
                sec as c_int,
                bindings::esp_err_to_name(esp_wifi_set_channel(ch, sec)),
            );
        } else if strcmp(argv[0], c"mesh".as_ptr()) == 0 && argc >= 2 {
            let pass = if argc >= 3 && strcmp(argv[2], c"-".as_ptr()) != 0 {
                argv[2] as *const c_char
            } else {
                c"".as_ptr()
            };
            let is_root = argc >= 4 && strcmp(argv[3], c"root".as_ptr()) == 0;
            let _ = openmac_wifi_set_mesh_mode(argv[1], pass, is_root);
            printf(
                c"updated mesh config id=%s root=%d\n".as_ptr(),
                argv[1],
                if is_root { 1 } else { 0 },
            );
        } else if strcmp(argv[0], c"dhcp".as_ptr()) == 0 && argc >= 2 {
            let enable = if strcmp(argv[1], c"on".as_ptr()) == 0 {
                true
            } else if strcmp(argv[1], c"off".as_ptr()) == 0 {
                false
            } else {
                printf(c"usage: dhcp <on|off>\n".as_ptr());
                return;
            };
            printf(
                c"mesh dhcp %s: %s\n".as_ptr(),
                argv[1],
                bindings::esp_err_to_name(openmac_mesh_set_dhcp(enable)),
            );
        } else if strcmp(argv[0], c"ip".as_ptr()) == 0 && argc >= 4 {
            printf(
                c"mesh ip %s/%s gw %s: %s\n".as_ptr(),
                argv[1],
                argv[2],
                argv[3],
                bindings::esp_err_to_name(openmac_mesh_set_static_ip(argv[1], argv[2], argv[3])),
            );
        } else if strcmp(argv[0], c"ping".as_ptr()) == 0 && argc >= 2 {
            let cnt: u32 = if argc >= 3 { atoi(argv[2]) as u32 } else { 5 };
            printf(
                c"ping %s: %s\n".as_ptr(),
                argv[1],
                bindings::esp_err_to_name(openmac_ping_host(argv[1], cnt, 500)),
            );
        } else if strcmp(argv[0], c"iperf".as_ptr()) == 0 && argc >= 2 {
            if strcmp(argv[1], c"stop".as_ptr()) == 0 {
                if !(*S_IPERF_TASK.get()).is_null() {
                    S_IPERF_ABORT.store(true, Ordering::Relaxed);
                    printf(c"iperf stopping\n".as_ptr());
                } else {
                    printf(c"iperf not running\n".as_ptr());
                }
                return;
            }
            if !(*S_IPERF_TASK.get()).is_null() {
                printf(c"iperf already running (use 'iperf stop')\n".as_ptr());
                return;
            }
            let cfg =
                calloc(1, mem::size_of::<openmac_iperf_cfg_t>()) as *mut openmac_iperf_cfg_t;
            if cfg.is_null() {
                printf(c"iperf: out of memory\n".as_ptr());
                return;
            }
            let mut have_mode = false;
            let mut have_dur = false;
            let mut i = 1usize;
            while i < argc {
                if strcmp(argv[i], c"-s".as_ptr()) == 0 {
                    (*cfg).is_server = true;
                    have_mode = true;
                } else if strcmp(argv[i], c"-c".as_ptr()) == 0 && i + 1 < argc {
                    i += 1;
                    (*cfg).is_server = false;
                    if bindings::ip4addr_aton(
                        argv[i],
                        &mut (*cfg).dst_ip as *mut _ as *mut bindings::ip4_addr_t,
                    ) == 0
                    {
                        printf(c"iperf: invalid ip '%s'\n".as_ptr(), argv[i]);
                        free(cfg as *mut c_void);
                        return;
                    }
                    have_mode = true;
                } else if strcmp(argv[i], c"-u".as_ptr()) == 0 {
                    (*cfg).is_udp = true;
                } else if strcmp(argv[i], c"-t".as_ptr()) == 0 && i + 1 < argc {
                    i += 1;
                    let sec = atoi(argv[i]);
                    if sec <= 0 {
                        printf(c"iperf: invalid duration\n".as_ptr());
                        free(cfg as *mut c_void);
                        return;
                    }
                    (*cfg).duration_s = sec as u32;
                    have_dur = true;
                } else {
                    printf(c"usage: iperf <-s|-c <ip>> [-u] [-t <sec>] | iperf stop\n".as_ptr());
                    free(cfg as *mut c_void);
                    return;
                }
                i += 1;
            }
            if !have_mode {
                printf(c"usage: iperf <-s|-c <ip>> [-u] [-t <sec>] | iperf stop\n".as_ptr());
                free(cfg as *mut c_void);
                return;
            }
            if !(*cfg).is_server && !have_dur {
                (*cfg).duration_s = 10;
            }
            S_IPERF_ABORT.store(false, Ordering::Relaxed);
            if bindings::xTaskCreatePinnedToCore(
                Some(openmac_iperf_task),
                c"openmac_iperf".as_ptr(),
                4096,
                cfg as *mut c_void,
                4,
                S_IPERF_TASK.get(),
                // Core 1 on ESP32-S3: lwIP tcpip is pinned there too
                // (CONFIG_LWIP_TCPIP_TASK_AFFINITY_CPU1), keeping core 0
                // dedicated to the priority-22/23 MAC + hardware tasks.
                if cfg!(openmac_target_esp32s3) { 1 } else { bindings::APP_TSK_NO_AFFINITY },
            ) != bindings::APP_PD_PASS
            {
                *S_IPERF_TASK.get() = ptr::null_mut();
                free(cfg as *mut c_void);
                printf(c"iperf: failed to start task\n".as_ptr());
            }
        } else if strcmp(argv[0], c"csi".as_ptr()) == 0 && argc >= 2 {
            if strcmp(argv[1], c"on".as_ptr()) == 0 {
                let ip = if argc >= 3 {
                    argv[2] as *const c_char
                } else {
                    ptr::null()
                };
                let port: u16 = if argc >= 4 {
                    atoi(argv[3]) as u16
                } else {
                    AQCI_DEFAULT_UDP_PORT
                };
                printf(
                    c"csi on: %s\n".as_ptr(),
                    bindings::esp_err_to_name(aquila_stream_start(ip, port)),
                );
            } else if strcmp(argv[1], c"off".as_ptr()) == 0 {
                printf(
                    c"csi off: %s\n".as_ptr(),
                    bindings::esp_err_to_name(aquila_stream_stop()),
                );
            } else if strcmp(argv[1], c"status".as_ptr()) == 0 {
                aquila_stream_print_status();
            } else if strcmp(argv[1], c"dump".as_ptr()) == 0 {
                let n: u32 = if argc >= 3 { atoi(argv[2]) as u32 } else { 5 };
                aquila_stream_request_dump(n);
            } else if strcmp(argv[1], c"gain".as_ptr()) == 0 && argc >= 3 {
                if strcmp(argv[2], c"auto".as_ptr()) == 0 {
                    let _ = aquila_stream_set_gain_lock(false, 0);
                } else if strcmp(argv[2], c"lock".as_ptr()) == 0 && argc >= 4 {
                    let _ = aquila_stream_set_gain_lock(true, atoi(argv[3]));
                } else {
                    printf(c"usage: csi gain lock <idx>|auto\n".as_ptr());
                }
            } else if strcmp(argv[1], c"sweep".as_ptr()) == 0 && argc >= 3 {
                if strcmp(argv[2], c"ht20".as_ptr()) == 0 {
                    let _ = aquila_stream_set_sweep(aquila_sweep_mode_t::AQUILA_SWEEP_HT20);
                } else if strcmp(argv[2], c"ht40".as_ptr()) == 0 {
                    let _ = aquila_stream_set_sweep(aquila_sweep_mode_t::AQUILA_SWEEP_HT40);
                } else if strcmp(argv[2], c"off".as_ptr()) == 0 {
                    let _ = aquila_stream_set_sweep(aquila_sweep_mode_t::AQUILA_SWEEP_OFF);
                } else {
                    printf(c"usage: csi sweep ht20|ht40|off\n".as_ptr());
                }
            } else if strcmp(argv[1], c"loop".as_ptr()) == 0 && argc >= 3 {
                if strcmp(argv[2], c"on".as_ptr()) == 0 {
                    aquila_stream_set_loop_ccw(true);
                } else if strcmp(argv[2], c"off".as_ptr()) == 0 {
                    aquila_stream_set_loop_ccw(false);
                } else {
                    printf(c"usage: csi loop on|off\n".as_ptr());
                }
            } else if strcmp(argv[1], c"probe".as_ptr()) == 0 {
                let ht40 = argc >= 3 && strcmp(argv[2], c"ht40".as_ptr()) == 0;
                let cnt: u32 = if argc >= 4 { atoi(argv[3]) as u32 } else { 4 };
                let _ = aquila_stream_send_probe(ht40, cnt);
            } else if strcmp(argv[1], c"rate".as_ptr()) == 0 && argc >= 3 {
                let peer_ms = atoi(argv[2]) as u32;
                let global_ms = if argc >= 4 {
                    atoi(argv[3]) as u32
                } else {
                    peer_ms / 2
                };
                aquila_stream_set_rate_limit(peer_ms, global_ms);
            } else if strcmp(argv[1], c"filter".as_ptr()) == 0 && argc >= 3 {
                if strcmp(argv[2], c"probe".as_ptr()) == 0 {
                    aquila_stream_set_filter(aquila_filter_mode_t::AQUILA_FILTER_PROBE);
                } else if strcmp(argv[2], c"ht".as_ptr()) == 0 {
                    aquila_stream_set_filter(aquila_filter_mode_t::AQUILA_FILTER_HT);
                } else if strcmp(argv[2], c"all".as_ptr()) == 0 {
                    aquila_stream_set_filter(aquila_filter_mode_t::AQUILA_FILTER_ALL);
                } else {
                    printf(c"usage: csi filter probe|ht|all\n".as_ptr());
                }
            } else if strcmp(argv[1], c"beacon".as_ptr()) == 0 && argc >= 3 {
                aquila_stream_set_beacon_ms(atoi(argv[2]) as u32);
            } else {
                printf(
                    c"usage: csi on [ip] [port] | off | status | dump [n] | gain lock <idx>|auto | sweep ht20|ht40|off | loop on|off | rate <peer_ms> [global_ms] | filter probe|ht|all | beacon <ms>\n"
                        .as_ptr(),
                );
            }
        } else if strcmp(argv[0], c"ota".as_ptr()) == 0 && argc >= 2 {
            if strcmp(argv[1], c"status".as_ptr()) == 0 {
                openmac_ota_print_status();
            } else if strcmp(argv[1], c"confirm".as_ptr()) == 0 {
                printf(
                    c"ota confirm: %s\n".as_ptr(),
                    bindings::esp_err_to_name(openmac_ota_confirm_valid()),
                );
            } else {
                printf(c"usage: ota status | confirm\n".as_ptr());
            }
        } else if strcmp(argv[0], c"ble".as_ptr()) == 0 && argc >= 2 {
            cli_handle_ble(argc, &argv);
        } else if strcmp(argv[0], c"crypto".as_ptr()) == 0 {
            if argc >= 2 && strcmp(argv[1], c"probe".as_ptr()) == 0 {
                cli_print_hwccmp_stats(c"crypto probe:".as_ptr());
                printf(c"hw crypto slot probe (0..24):\n".as_ptr());
                for slot in 0u8..25u8 {
                    let mut p = openmac_hal::HwCryptoSlotProbe::default();
                    if openmac_hal::openmac_hw_crypto_probe_slot(slot, &mut p) {
                        printf(
                            c"  slot=%2u addr=0x%08lx active=%u rw=%u g128=%u g256=%u w0=0x%08lx w1=0x%08lx\n"
                                .as_ptr(),
                            slot as c_uint,
                            p.slot_base as c_ulong,
                            p.active as c_uint,
                            p.rw_ok as c_uint,
                            p.gcmp128_bits as c_uint,
                            p.gcmp256_bits as c_uint,
                            p.orig_w0 as c_ulong,
                            p.orig_w1 as c_ulong,
                        );
                    }
                }
            } else if argc >= 4 && strcmp(argv[1], c"hwtx".as_ptr()) == 0 {
                // crypto hwtx <slot> <pn> [feat9]
                //
                // Bench experiment for hardware TX encryption: programs a
                // test key, arms the CCMP engine per the decoded IDF
                // hal_crypto_enable(ifx, 4, flag) sequence, sends one
                // hardware-encrypted frame, then disarms. Watch the AP peer
                // for the MIC-failure dump: mic=0 + plaintext payload means
                // passthrough; mic!=0 + random-looking payload means the
                // S3 WDEV really encrypted.
                let slot = atoi(argv[2]);
                let pn = atoi(argv[3]);
                let mode = if argc >= 5 { atoi(argv[4]) } else { 2 };
                let feat9 = argc >= 6 && strcmp(argv[5], c"feat9".as_ptr()) == 0;
                let noarm = argc >= 6 && strcmp(argv[5], c"noarm".as_ptr()) == 0;
                if slot < 0 || slot > 24 || pn <= 0 || mode < 0 || mode > 2 {
                    printf(
                        c"usage: crypto hwtx <slot 0..24> <pn> <mode 0|1|2> [feat9|noarm]\n"
                            .as_ptr(),
                    );
                } else {
                    // Bench MACs: board 0's AP (14:c1:9f:cf:1f:09) is the
                    // fixed destination; the source is this board's own STA
                    // MAC so the AP client lookup matches.
                    let mut src = [0u8; 6];
                    let _ = esp_wifi_get_mac(bindings::wifi_interface_t_WIFI_IF_STA, src.as_mut_ptr());
                    let dst: [u8; 6] = [0x14, 0xc1, 0x9f, 0xcf, 0x1f, 0x09];
                    let key: [u8; 16] = [0x33; 16];
                    let ok = openmac_hal::openmac_hw_crypto_tx_test(
                        slot as u8,
                        src.as_ptr(),
                        dst.as_ptr(),
                        key.as_ptr(),
                        pn as u32,
                        !noarm,
                        !noarm,
                        feat9,
                        mode as u8,
                    );
                    printf(
                        c"crypto hwtx slot=%d pn=%d mode=%d feat9=%d -> %d (src %02x:%02x:%02x:%02x:%02x:%02x)\n"
                            .as_ptr(),
                        slot as c_int,
                        pn as c_int,
                        mode as c_int,
                        feat9 as c_int,
                        ok as c_int,
                        src[0] as c_uint,
                        src[1] as c_uint,
                        src[2] as c_uint,
                        src[3] as c_uint,
                        src[4] as c_uint,
                        src[5] as c_uint,
                    );
                }
            } else if argc >= 2 && strcmp(argv[1], c"hwdisarm".as_ptr()) == 0 {
                openmac_hal::openmac_hw_crypto_disarm();
                printf(c"crypto hwdisarm done\n".as_ptr());
            } else if argc >= 2 && strcmp(argv[1], c"hwstats".as_ptr()) == 0 {
                cli_print_hwccmp_stats(c"crypto".as_ptr());
            } else if argc >= 2 && strcmp(argv[1], c"hwccmp".as_ptr()) == 0 {
                cli_handle_hwccmp();
            } else {
                printf(
                    c"usage: crypto probe | hwstats | hwtx <slot> <pn> <mode> [feat9|noarm] | hwdisarm | hwccmp\n"
                        .as_ptr(),
                );
            }
        } else if strcmp(argv[0], c"sdr".as_ptr()) == 0 {
            cli_handle_sdr(argc, &argv);
        } else if strcmp(argv[0], c"lte".as_ptr()) == 0 {
            crate::lte_cli::device::cli_handle_lte(argc, &argv);
        } else if strcmp(argv[0], c"elrs".as_ptr()) == 0 {
            crate::radio_cli::device::cli_handle_elrs(argc8, &argv8);
        } else if strcmp(argv[0], c"rc".as_ptr()) == 0 {
            crate::radio_cli::device::cli_handle_rc(argc8, &argv8);
        } else if strcmp(argv[0], c"ism".as_ptr()) == 0 {
            crate::radio_cli::device::cli_handle_ism(argc8, &argv8);
        } else if strcmp(argv[0], c"dect".as_ptr()) == 0 {
            crate::radio_cli::device::cli_handle_dect(argc8, &argv8);
        } else if strcmp(argv[0], c"ntn".as_ptr()) == 0 {
            crate::radio_cli::device::cli_handle_ntn(argc8, &argv8);
        } else if strcmp(argv[0], c"dvbt".as_ptr()) == 0 {
            crate::radio_cli::device::cli_handle_dvbt(argc8, &argv8);
        } else if strcmp(argv[0], c"reboot".as_ptr()) == 0 {
            printf(c"rebooting...\n".as_ptr());
            bindings::vTaskDelay(pd_ms_to_ticks(100));
            bindings::esp_restart();
        } else {
            printf(c"unknown command '%s' (type 'help')\n".as_ptr(), argv[0]);
        }
    }

    #[no_mangle]
    pub unsafe extern "C" fn openmac_cli_exec_line(line: *const c_char) {
        if !sdkconfig::CONFIG_OPENMAC_BENCH_CLI {
            return;
        }
        if line.is_null() || *line == 0 {
            return;
        }
        let mut copy = [0 as c_char; 160];
        copy_cstr_trunc(copy.as_mut_ptr() as *mut u8, copy.len(), line);
        cli_handle_line(copy.as_mut_ptr());
        // The line may carry a WiFi/mesh passphrase; wipe the stack copy.
        for b in copy.iter_mut() {
            *b = 0;
        }
    }

    unsafe extern "C" fn openmac_cli_task(_arg: *mut c_void) {
        let mut buf = [0 as c_char; 160];
        let mut pos = 0usize;

        loop {
            let ch = getchar();
            if ch < 0 {
                bindings::vTaskDelay(pd_ms_to_ticks(50));
                continue;
            }
            let b = ch as u8;
            if b == b'\r' || b == b'\n' {
                buf[pos] = 0;
                if pos > 0 {
                    cli_handle_line(buf.as_mut_ptr());
                    // The line may carry a WiFi/mesh passphrase; wipe the
                    // task-stack buffer so secrets do not persist in RAM.
                    for b in buf.iter_mut() {
                        *b = 0;
                    }
                    pos = 0;
                }
            } else if b == 0x08 || b == 0x7f {
                if pos > 0 {
                    pos -= 1;
                }
            } else if pos + 1 < buf.len() {
                buf[pos] = b as c_char;
                pos += 1;
            }
        }
    }

    #[no_mangle]
    pub unsafe extern "C" fn app_main() {
        let mut ret = bindings::nvs_flash_init();
        if ret == bindings::APP_ESP_ERR_NVS_NO_FREE_PAGES
            || ret == bindings::APP_ESP_ERR_NVS_NEW_VERSION_FOUND
        {
            bindings::esp_log_write(
                bindings::esp_log_level_t_ESP_LOG_WARN,
                TAG,
                c"W (%lu) %s: erasing NVS flash partition (err=0x%x)\n".as_ptr(),
                bindings::esp_log_timestamp() as c_ulong,
                TAG,
                ret as c_uint,
            );
            esp_error_check(bindings::nvs_flash_erase(), c"nvs_flash_erase()".as_ptr());
            ret = bindings::nvs_flash_init();
        }
        esp_error_check(ret, c"nvs_flash_init()".as_ptr());

        bindings::esp_log_write(
            bindings::esp_log_level_t_ESP_LOG_INFO,
            TAG,
            c"I (%lu) %s: esp32-open-mac starting (PHY version: %s)\n".as_ptr(),
            bindings::esp_log_timestamp() as c_ulong,
            TAG,
            get_phy_version_str(),
        );

        esp_error_check(bindings::esp_netif_init(), c"esp_netif_init()".as_ptr());
        esp_error_check(
            bindings::esp_event_loop_create_default(),
            c"esp_event_loop_create_default()".as_ptr(),
        );

        openmac_init_mac_addresses();
        esp_error_check(openmac_netif_start(), c"openmac_netif_start()".as_ptr());

        // Start both mesh and AP interfaces simultaneously so the device
        // can mesh on mesh.jupiter.au while bridging clients on iot.jupiter.au.
        openmac_netif_up(bindings::rs_mac_interface_type_t_AP_2_MAC_INTERFACE_TYPE);
        openmac_netif_up(bindings::rs_mac_interface_type_t_MESH_1_MAC_INTERFACE_TYPE);

        let mut wifi_cfg: bindings::wifi_init_config_t = mem::zeroed();
        wifi_cfg.magic = openmac_wifi::bindings::OPENMAC_WIFI_INIT_CONFIG_MAGIC;
        esp_error_check(esp_wifi_init(&wifi_cfg), c"esp_wifi_init(&wifi_cfg)".as_ptr());

        if !sdkconfig::CONFIG_OPENMAC_MODE_MESH && !sdkconfig::CONFIG_OPENMAC_MODE_MESH_AP {
            esp_error_check(esp_wifi_start(), c"esp_wifi_start()".as_ptr());
            if (sdkconfig::CONFIG_OPENMAC_MODE_STA || sdkconfig::CONFIG_OPENMAC_MODE_APSTA)
                && sdkconfig::CONFIG_OPENMAC_STA_AUTO_CONNECT
                && !sdkconfig::CONFIG_OPENMAC_STA_SSID.is_empty()
            {
                esp_error_check(esp_wifi_connect(), c"esp_wifi_connect()".as_ptr());
            }
        } else {
            // Auto-start mesh (or mesh+AP bridge) on boot using sdkconfig values
            openmac_netif_set_mesh_active(true);
            let mesh_sec = if sdkconfig::CONFIG_OPENMAC_HT40_ENABLE {
                if sdkconfig::CONFIG_OPENMAC_MESH_CHANNEL <= 9 {
                    bindings::wifi_second_chan_t_WIFI_SECOND_CHAN_ABOVE
                } else {
                    bindings::wifi_second_chan_t_WIFI_SECOND_CHAN_BELOW
                }
            } else {
                bindings::wifi_second_chan_t_WIFI_SECOND_CHAN_NONE
            };
            if sdkconfig::CONFIG_OPENMAC_MODE_MESH_AP {
                let _ = openmac_wifi_set_mesh_ap_mode(
                    ptr::null(),
                    ptr::null(),
                    false,
                    ptr::null(),
                    ptr::null(),
                );
            } else {
                let _ = esp_wifi_set_channel(sdkconfig::CONFIG_OPENMAC_MESH_CHANNEL as u8, mesh_sec);
                let _ = openmac_wifi_set_mesh_mode(ptr::null(), ptr::null(), false);
            }
            let _ = esp_wifi_start();
        }

        #[cfg(openmac_coex_ble_self_test)]
        {
            openmac_coex_ble_test_start();
        }

        if sdkconfig::CONFIG_OPENMAC_OTA_ENABLE {
            esp_error_check(
                openmac_ota_server_start(),
                c"openmac_ota_server_start()".as_ptr(),
            );
        }

        if sdkconfig::CONFIG_OPENMAC_BENCH_CLI {
            let cli_ok = bindings::xTaskCreatePinnedToCore(
                Some(openmac_cli_task),
                c"openmac_cli".as_ptr(),
                5120,
                ptr::null_mut(),
                4,
                ptr::null_mut(),
                // Pin CLI to Core 1 so per-core `ccount` timing never jumps cores.
                if cfg!(openmac_target_esp32s3) { 1 } else { bindings::APP_TSK_NO_AFFINITY },
            );
            if cli_ok != bindings::APP_PD_PASS {
                // A transient allocation failure must not abort the whole
                // firmware into a boot loop; continue without the bench CLI.
                bindings::esp_log_write(
                    bindings::esp_log_level_t_ESP_LOG_WARN,
                    TAG,
                    c"W (%lu) %s: bench CLI task creation failed (rc=%d); continuing without CLI\n"
                        .as_ptr(),
                    bindings::esp_log_timestamp() as c_ulong,
                    TAG,
                    cli_ok as c_int,
                );
            }
        }
    }
}

#[cfg(openmac_has_app_bindings)]
pub use device::*;
