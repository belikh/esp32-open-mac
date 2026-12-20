//! Compact, strictly RX-only CLI handlers for `elrs`, `rc`, `ism`, `dect`, `ntn`, and `dvbt`.
//!
//! Keeps `openmac_cli`'s stack frame small by running every live capture and DSP scan on a
//! short-lived Core 1 task backed by Octal PSRAM buffers (`tx-lab` stays off everywhere).
//!
//! IQ orientation rule:
//! - `openmac_sdr_pingpong_capture_1p92m` ALREADY negates `Q` (`invert_q = false` downstream).
//! - Raw Bank 2 `burst_capture_raw` leaves `Q` un-negated (`I - jQ`), so unpack with
//!   `s.q = s.q.saturating_neg()` before passing to demodulators with `invert_q = false`.

#[cfg(openmac_has_app_bindings)]
pub mod device {
    use crate::bindings;
    use crate::util::{atoi, calloc, free, pd_ms_to_ticks, printf, strcmp, SyncCell};
    use core::ffi::{c_char, c_int, c_uint, c_ulong, c_void};
    use core::mem;
    use core::ptr;
    use core::sync::atomic::{AtomicBool, Ordering};

    const MALLOC_CAP_SPIRAM: u32 = 1 << 10;
    const MALLOC_CAP_INTERNAL: u32 = 1 << 11;
    const MALLOC_CAP_8BIT: u32 = 1 << 2;
    const RADIO_TASK_STACK: u32 = 16_384;

    extern "C" {
        fn heap_caps_calloc(nmemb: usize, size: usize, caps: u32) -> *mut c_void;
        fn heap_caps_get_largest_free_block(caps: u32) -> usize;
        fn uxTaskGetStackHighWaterMark(xTask: bindings::TaskHandle_t) -> bindings::UBaseType_t;
    }

    static S_RADIO_RUNNING: AtomicBool = AtomicBool::new(false);
    static S_LAST_TASK_HWM: SyncCell<u32> = SyncCell::new(0);

    #[inline]
    unsafe fn alloc_psram_only(nmemb: usize, size: usize) -> *mut c_void {
        heap_caps_calloc(nmemb, size, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT)
    }

    #[inline]
    fn stack_hwm_bytes() -> u32 {
        unsafe { uxTaskGetStackHighWaterMark(ptr::null_mut()) as u32 }
    }

    #[inline]
    unsafe fn print_str_slice(s: &str) {
        let b = s.as_bytes();
        printf(c"%.*s".as_ptr(), b.len() as c_int, b.as_ptr() as *const c_char);
    }

    #[derive(Clone, Copy)]
    enum RadioJobKind {
        ElrsScan,
        RcScan,
        IsmEsb { rate_mbps: u8 },
        IsmAnt { ch: u8 },
        NtnScan,
    }

    struct RadioJob {
        kind: RadioJobKind,
        mhz: u32,
        ms: u32,
        done: AtomicBool,
    }

    #[cfg(all(target_arch = "xtensa", openmac_target_esp32s3))]
    fn pingpong_err_str(rc: i32) -> *const c_char {
        match rc {
            -1 => c"invalid_arg".as_ptr(),
            -2 => c"unavailable_single_bank".as_ptr(),
            -3 => c"psram_oom".as_ptr(),
            -4 => c"timeout".as_ptr(),
            -5 => c"seam_overrun".as_ptr(),
            _ => c"unknown".as_ptr(),
        }
    }

    #[cfg(all(target_arch = "xtensa", openmac_target_esp32s3))]
    fn rms_dbfs_x10(samples: &[[i16; 2]]) -> i32 {
        if samples.is_empty() {
            return -999;
        }
        let mut acc: u64 = 0;
        for s in samples {
            let ii = s[0] as i64;
            let qq = s[1] as i64;
            acc = acc.saturating_add((ii * ii + qq * qq) as u64);
        }
        let mean = (acc as f64) / (samples.len() as f64);
        // Full-scale 10-bit signed IQ amplitude is 512 (`512^2 = 262_144`).
        let ratio = (mean / 262_144.0).max(1.0e-10);
        let db = 10.0 * openmac_lte::phy::log10_f32(ratio as f32);
        (db * 10.0) as i32
    }

    #[cfg(all(target_arch = "xtensa", openmac_target_esp32s3))]
    fn peak_dbfs_x10(samples: &[[i16; 2]]) -> i32 {
        let mut mx: u64 = 0;
        for s in samples {
            let ii = s[0] as i64;
            let qq = s[1] as i64;
            let p = (ii * ii + qq * qq) as u64;
            if p > mx {
                mx = p;
            }
        }
        let ratio = ((mx as f64) / 262_144.0).max(1.0e-10);
        let db = 10.0 * openmac_lte::phy::log10_f32(ratio as f32);
        (db * 10.0) as i32
    }

    #[cfg(all(target_arch = "xtensa", openmac_target_esp32s3))]
    unsafe fn capture_raw_16m_iq<T: Copy>(
        count: usize,
        make_sample: fn(i16, i16) -> T,
        out_ptr: *mut T,
    ) -> Result<(usize, i32, i32), *const c_char> {
        use openmac_sdr::capture::{burst_capture_raw, BurstConfig};
        use openmac_sdr::{IqSample, SdrRate};

        let n = count.min(openmac_sdr::regs::DUMP_BURST_MAX_WORDS);
        let words_ptr = alloc_psram_only(n, mem::size_of::<u32>()) as *mut u32;
        if words_ptr.is_null() {
            return Err(c"psram_oom".as_ptr());
        }
        let words = core::slice::from_raw_parts_mut(words_ptr, n);
        let cfg = match BurstConfig::new(n, SdrRate::Msps16) {
            Ok(c) => c,
            Err(_) => {
                free(words_ptr as *mut c_void);
                return Err(c"invalid_burst_cfg".as_ptr());
            }
        };
        let res = burst_capture_raw(&cfg, words);
        let ret = match res {
            Ok(r) if !r.timed_out && r.sentinel_hits == 0 => {
                let mut acc: f64 = 0.0;
                let mut mx: f64 = 0.0;
                for (i, &w) in words.iter().take(r.count).enumerate() {
                    let mut s = IqSample::from_raw(w);
                    // Raw Bank 2 capture is spectrally inverted (I - jQ); negate Q once.
                    s.q = s.q.saturating_neg();
                    let p = (s.i as f64) * (s.i as f64) + (s.q as f64) * (s.q as f64);
                    acc += p;
                    if p > mx {
                        mx = p;
                    }
                    *out_ptr.add(i) = make_sample(s.i, s.q);
                }
                let mean = (acc / (r.count.max(1) as f64) / 262_144.0).max(1.0e-10);
                let pk = (mx / 262_144.0).max(1.0e-10);
                let rms_x10 = (10.0 * openmac_lte::phy::log10_f32(mean as f32) * 10.0) as i32;
                let pk_x10 = (10.0 * openmac_lte::phy::log10_f32(pk as f32) * 10.0) as i32;
                Ok((r.count, rms_x10, pk_x10))
            }
            Ok(r) if r.timed_out => Err(c"timeout".as_ptr()),
            Ok(_) => Err(c"sentinel_hit".as_ptr()),
            Err(_) => Err(c"capture_err".as_ptr()),
        };
        free(words_ptr as *mut c_void);
        ret
    }

    #[cfg(all(target_arch = "xtensa", openmac_target_esp32s3))]
    unsafe fn run_elrs_scan(mhz: u32, ms: u32) {
        use openmac_elrs::{
            CodingRate, FlrcCodingRate, FlrcConfig, FlrcDemodulator, FlrcWorkspace, Iq16,
            LoraConfig, LoraDemodulator, LoraWorkspace2G4,
        };
        use openmac_sdr::regs::DUMP_BURST_MAX_WORDS;
        use openmac_sdr::runtime::{openmac_sdr_pingpong_capture_1p92m, openmac_sdr_set_freq};

        let t0_us = bindings::esp_timer_get_time();
        let max_pp = (ms as usize) * 1_920;
        let pp_ptr = alloc_psram_only(max_pp, mem::size_of::<[i16; 2]>()) as *mut [i16; 2];
        let lora_in_n = ((max_pp as u64) * 1_625 / 1_920) as usize;
        let lora_ptr = alloc_psram_only(lora_in_n.max(1), mem::size_of::<Iq16>()) as *mut Iq16;
        let ws_ptr = alloc_psram_only(1, mem::size_of::<LoraWorkspace2G4>()) as *mut LoraWorkspace2G4;
        if pp_ptr.is_null() || lora_ptr.is_null() || ws_ptr.is_null() {
            if !pp_ptr.is_null() { free(pp_ptr as *mut c_void); }
            if !lora_ptr.is_null() { free(lora_ptr as *mut c_void); }
            if !ws_ptr.is_null() { free(ws_ptr as *mut c_void); }
            printf(c"elrs scan err: psram oom\n".as_ptr());
            return;
        }

        if openmac_sdr_set_freq(mhz) != 0 {
            printf(c"elrs scan: warning - PLL may be out of window at %lu MHz\n".as_ptr(), mhz as c_ulong);
        }
        bindings::vTaskDelay(1);
        let mut overruns: u32 = 0;
        let rc = openmac_sdr_pingpong_capture_1p92m(pp_ptr, max_pp, ms, &mut overruns);
        let (n_pp, rms_x10, pk_x10, lora_msg) = if rc < 0 {
            (0usize, -999, -999, pingpong_err_str(rc))
        } else {
            let n = (rc as usize).min(max_pp);
            let pp = core::slice::from_raw_parts(pp_ptr, n);
            let rms = rms_dbfs_x10(pp);
            let pk = peak_dbfs_x10(pp);

            // Ping-pong ALREADY negates Q: copy verbatim and set `invert_q = false`.
            let out_n = ((n as u64) * 1_625 / 1_920) as usize;
            let out_n = out_n.min(lora_in_n);
            let lora_iq = core::slice::from_raw_parts_mut(lora_ptr, out_n);
            let step = 1_920_000.0f32 / 1_625_000.0f32;
            let max_idx = n.saturating_sub(2);
            for (i, dst) in lora_iq.iter_mut().enumerate() {
                let pos = (i as f32) * step;
                let idx = (pos as usize).min(max_idx);
                let frac = pos - (idx as f32);
                let a = pp[idx];
                let b = pp[idx + 1];
                *dst = Iq16 {
                    i: (a[0] as f32 + (b[0] - a[0]) as f32 * frac) as i16,
                    q: (a[1] as f32 + (b[1] - a[1]) as f32 * frac) as i16,
                };
            }

            let mut msg = c"no_sync".as_ptr();
            if let Ok(mut cfg) = LoraConfig::new_2g4(812_500, 6, CodingRate::Cr4_7) {
                cfg.invert_q = false;
                let ws = &mut *ws_ptr;
                *ws = LoraWorkspace2G4::new();
                let mut payload = [0u8; 64];
                match LoraDemodulator::demodulate(lora_iq, &cfg, ws, &mut payload) {
                    Ok(res) => {
                        let snr_x10 = (res.snr_db * 10.0) as i32;
                        printf(
                            c"elrs scan lora: OK %lu MHz bw=812.5k sf=6 len=%lu crc=%d snr=%d.%ddB cfo=%ldHz\n"
                                .as_ptr(),
                            mhz as c_ulong,
                            res.payload_len as c_ulong,
                            if res.crc_ok { 1 } else { 0 } as c_int,
                            (snr_x10 / 10) as c_int,
                            (snr_x10.unsigned_abs() % 10) as c_uint,
                            res.cfo_hz as c_int,
                        );
                        msg = c"decoded".as_ptr();
                    }
                    Err(openmac_elrs::ElrsError::SyncNotFound) => msg = c"no_sync".as_ptr(),
                    Err(openmac_elrs::ElrsError::CrcMismatch) => msg = c"crc_mismatch".as_ptr(),
                    Err(_) => msg = c"demod_err".as_ptr(),
                }
            }
            (n, rms, pk, msg)
        };

        free(pp_ptr as *mut c_void);
        free(lora_ptr as *mut c_void);
        free(ws_ptr as *mut c_void);

        // Also run one 16 MS/s raw Bank 2 burst resampled to 5.2 MS/s for 1.3 Mbit/s FLRC check.
        let mut flrc_msg = c"skipped".as_ptr();
        let raw_ptr = alloc_psram_only(DUMP_BURST_MAX_WORDS, mem::size_of::<Iq16>()) as *mut Iq16;
        let flrc_n = ((DUMP_BURST_MAX_WORDS as u64) * 5_200 / 16_000) as usize;
        let flrc_ptr = alloc_psram_only(flrc_n, mem::size_of::<Iq16>()) as *mut Iq16;
        let fws_ptr = alloc_psram_only(1, mem::size_of::<FlrcWorkspace>()) as *mut FlrcWorkspace;
        if !raw_ptr.is_null() && !flrc_ptr.is_null() && !fws_ptr.is_null() {
            bindings::vTaskDelay(1);
            fn mk(i: i16, q: i16) -> Iq16 {
                Iq16 { i, q }
            }
            if let Ok((rn, _rms16, _pk16)) = capture_raw_16m_iq(DUMP_BURST_MAX_WORDS, mk, raw_ptr) {
                let raw = core::slice::from_raw_parts(raw_ptr, rn);
                let out_n = ((rn as u64) * 5_200 / 16_000) as usize;
                let out_n = out_n.min(flrc_n);
                let flrc_iq = core::slice::from_raw_parts_mut(flrc_ptr, out_n);
                let step = 16_000_000.0f32 / 5_200_000.0f32;
                let max_idx = rn.saturating_sub(2);
                for (i, dst) in flrc_iq.iter_mut().enumerate() {
                    let pos = (i as f32) * step;
                    let idx = (pos as usize).min(max_idx);
                    let frac = pos - (idx as f32);
                    let a = raw[idx];
                    let b = raw[idx + 1];
                    *dst = Iq16 {
                        i: (a.i as f32 + (b.i - a.i) as f32 * frac) as i16,
                        q: (a.q as f32 + (b.q - a.q) as f32 * frac) as i16,
                    };
                }
                if let Ok(mut fcfg) = FlrcConfig::new_2g4(1_300_000, FlrcCodingRate::Cr1_2) {
                    fcfg.invert_q = false; // `q` already negated in capture_raw_16m_iq
                    let fws = &mut *fws_ptr;
                    *fws = FlrcWorkspace::new();
                    let mut pay = [0u8; 48];
                    flrc_msg = match FlrcDemodulator::demodulate(flrc_iq, &fcfg, fws, &mut pay) {
                        Ok(r) => {
                            printf(
                                c"elrs scan flrc: OK %lu MHz 1.3M len=%lu cfo=%ldHz\n".as_ptr(),
                                mhz as c_ulong,
                                r.payload_len as c_ulong,
                                r.cfo_hz as c_int,
                            );
                            c"decoded".as_ptr()
                        }
                        Err(openmac_elrs::ElrsError::SyncNotFound) => c"no_sync".as_ptr(),
                        Err(openmac_elrs::ElrsError::CrcMismatch) => c"crc_mismatch".as_ptr(),
                        Err(openmac_elrs::ElrsError::InvalidArg) => c"invalid_hdr".as_ptr(),
                        Err(openmac_elrs::ElrsError::BufferTooShort) => c"buf_short".as_ptr(),
                        Err(openmac_elrs::ElrsError::BufferTooSmall) => c"buf_small".as_ptr(),
                        Err(openmac_elrs::ElrsError::FecFailure) => c"fec_err".as_ptr(),
                        Err(_) => c"demod_err".as_ptr(),
                    };
                }
            } else {
                flrc_msg = c"cap_err".as_ptr();
            }
        }
        if !raw_ptr.is_null() { free(raw_ptr as *mut c_void); }
        if !flrc_ptr.is_null() { free(flrc_ptr as *mut c_void); }
        if !fws_ptr.is_null() { free(fws_ptr as *mut c_void); }

        let dt_ms = (bindings::esp_timer_get_time().saturating_sub(t0_us) / 1000) as u32;
        printf(
            c"elrs scan: %lu MHz n_pp=%lu ms=%lu rms=%d.%ddBFS peak=%d.%ddBFS lora=%s flrc=%s overruns=%lu dt=%lu ms hwm=%lu\n"
                .as_ptr(),
            mhz as c_ulong,
            n_pp as c_ulong,
            ms as c_ulong,
            (rms_x10 / 10) as c_int,
            (rms_x10.unsigned_abs() % 10) as c_uint,
            (pk_x10 / 10) as c_int,
            (pk_x10.unsigned_abs() % 10) as c_uint,
            lora_msg,
            flrc_msg,
            overruns as c_ulong,
            dt_ms as c_ulong,
            stack_hwm_bytes() as c_ulong,
        );
    }

    #[cfg(all(target_arch = "xtensa", openmac_target_esp32s3))]
    unsafe fn scan_rc_window_yielding(
        samples: &[openmac_rc::IqSample],
        sample_rate_hz: u32,
        mhz: u16,
    ) -> Option<openmac_rc::ScanResult> {
        use openmac_rc::afhds2a::Afhds2aReceiver;
        use openmac_rc::dsmx::{DsmxPacket, DsmxReceiver};
        use openmac_rc::fasst::{FasstMode, FasstReceiver};
        use openmac_rc::frsky::{FrskyD16Receiver, FrskyRate};
        use openmac_rc::{RcProtocol, ScanResult, ISM_24_BAND};

        if samples.len() < 32 {
            return None;
        }
        let channel = mhz.saturating_sub(ISM_24_BAND.min_freq_mhz) as u8;

        // Run one protocol at a time with `vTaskDelay(1)` between stages so `IDLE1` always feeds WDT.
        let mut afhds = Afhds2aReceiver::new();
        if let Ok(rep) = afhds.process_iq(samples, sample_rate_hz, false) {
            return Some(ScanResult {
                protocol: RcProtocol::Afhds2a,
                channel,
                freq_mhz: mhz,
                tx_id: rep.packet.tx_id(),
                rssi_dbfs_x10: rep.rssi_dbfs_x10,
                snr_db_x10: rep.snr_db_x10,
                cfo_hz: rep.cfo_hz,
                channels: rep.channels,
            });
        }
        bindings::vTaskDelay(1);

        let mut frsky = FrskyD16Receiver::new(FrskyRate::Rate300k);
        if let Ok(rep) = frsky.process_iq(samples, sample_rate_hz, false) {
            return Some(ScanResult {
                protocol: RcProtocol::FrskyD16,
                channel,
                freq_mhz: mhz,
                tx_id: rep.frame.tx_id() as u32,
                rssi_dbfs_x10: rep.rssi_dbfs_x10,
                snr_db_x10: rep.snr_db_x10,
                cfo_hz: rep.cfo_hz,
                channels: rep.channels,
            });
        }
        bindings::vTaskDelay(1);

        let mut fasst = FasstReceiver::new(FasstMode::SevenCh);
        if let Ok(rep) = fasst.process_iq(samples, sample_rate_hz, false) {
            return Some(ScanResult {
                protocol: RcProtocol::Fasst,
                channel,
                freq_mhz: mhz,
                tx_id: rep.frame.tx_id(),
                rssi_dbfs_x10: rep.rssi_dbfs_x10,
                snr_db_x10: rep.snr_db_x10,
                cfo_hz: rep.cfo_hz,
                channels: rep.channels,
            });
        }
        bindings::vTaskDelay(1);

        let mut dsmx = DsmxReceiver::unbound();
        if let Ok(rep) = dsmx.process_iq(samples, sample_rate_hz, false) {
            let tx_id = match rep.packet {
                DsmxPacket::Bind(b) => u32::from_be_bytes(b.mfg_id),
                _ => 0,
            };
            return Some(ScanResult {
                protocol: RcProtocol::Dsmx,
                channel,
                freq_mhz: mhz,
                tx_id,
                rssi_dbfs_x10: rep.rssi_dbfs_x10,
                snr_db_x10: rep.snr_db_x10,
                cfo_hz: rep.cfo_hz,
                channels: rep.channels,
            });
        }
        bindings::vTaskDelay(1);
        None
    }

    #[cfg(all(target_arch = "xtensa", openmac_target_esp32s3))]
    unsafe fn run_rc_scan(mhz: u32, ms: u32) {
        use openmac_rc::{IqSample as RcIq, RcProtocol};
        use openmac_sdr::regs::DUMP_BURST_MAX_WORDS;
        use openmac_sdr::runtime::{openmac_sdr_pingpong_capture_1p92m, openmac_sdr_set_freq};

        const RC_WIN_1P92M: usize = 3_840; // 2.0 ms peak-energy window avoids >5s WDT starvation
        let t0_us = bindings::esp_timer_get_time();
        let max_pp = (ms as usize) * 1_920;
        let pp_ptr = alloc_psram_only(max_pp, mem::size_of::<[i16; 2]>()) as *mut [i16; 2];
        let win_len = max_pp.min(RC_WIN_1P92M);
        let rc_pp_ptr = alloc_psram_only(win_len.max(1), mem::size_of::<RcIq>()) as *mut RcIq;
        let rc_16_ptr = alloc_psram_only(DUMP_BURST_MAX_WORDS, mem::size_of::<RcIq>()) as *mut RcIq;
        let dec4_cap = DUMP_BURST_MAX_WORDS / 4;
        let rc_4m_ptr = alloc_psram_only(dec4_cap, mem::size_of::<RcIq>()) as *mut RcIq;
        if pp_ptr.is_null() || rc_pp_ptr.is_null() || rc_16_ptr.is_null() || rc_4m_ptr.is_null() {
            if !pp_ptr.is_null() { free(pp_ptr as *mut c_void); }
            if !rc_pp_ptr.is_null() { free(rc_pp_ptr as *mut c_void); }
            if !rc_16_ptr.is_null() { free(rc_16_ptr as *mut c_void); }
            if !rc_4m_ptr.is_null() { free(rc_4m_ptr as *mut c_void); }
            printf(c"rc scan err: psram oom\n".as_ptr());
            return;
        }

        if openmac_sdr_set_freq(mhz) != 0 {
            printf(c"rc scan: warning - PLL may be out of window at %lu MHz\n".as_ptr(), mhz as c_ulong);
        }
        let mut overruns: u32 = 0;
        let mut rms_x10 = -999;
        let mut pk_x10 = -999;
        let mut n_pp = 0usize;
        let mut win_off = 0usize;
        let mut hit = None;

        bindings::vTaskDelay(1);
        let rc = openmac_sdr_pingpong_capture_1p92m(pp_ptr, max_pp, ms, &mut overruns);
        if rc >= 0 {
            n_pp = (rc as usize).min(max_pp);
            let pp = core::slice::from_raw_parts(pp_ptr, n_pp);
            rms_x10 = rms_dbfs_x10(pp);
            pk_x10 = peak_dbfs_x10(pp);

            // Pick the highest-energy 2.0 ms slice instead of running 4 unyielding scans over 38,400 samples.
            let actual_win = n_pp.min(win_len);
            if n_pp > actual_win {
                let mut best_e: u64 = 0;
                let mut pos = 0usize;
                while pos + actual_win <= n_pp {
                    let mut e: u64 = 0;
                    let mut j = 0usize;
                    while j < actual_win {
                        let p = pp[pos + j];
                        e = e.saturating_add((p[0] as i64 * p[0] as i64 + p[1] as i64 * p[1] as i64) as u64);
                        j += 4;
                    }
                    if e > best_e {
                        best_e = e;
                        win_off = pos;
                    }
                    pos += actual_win / 2;
                }
            }
            let rc_iq = core::slice::from_raw_parts_mut(rc_pp_ptr, actual_win);
            // Ping-pong ALREADY negates Q: copy verbatim and pass `invert_q = false`.
            for (i, &p) in pp[win_off..win_off + actual_win].iter().enumerate() {
                rc_iq[i] = RcIq::new(p[0], p[1]);
            }
            hit = scan_rc_window_yielding(rc_iq, 1_920_000, mhz as u16);
        }

        let mut n_16m = 0usize;
        if hit.is_none() {
            bindings::vTaskDelay(1);
            fn mk(i: i16, q: i16) -> RcIq {
                RcIq::new(i, q)
            }
            if let Ok((rn, rms16, pk16)) = capture_raw_16m_iq(DUMP_BURST_MAX_WORDS, mk, rc_16_ptr) {
                n_16m = rn;
                if n_pp == 0 {
                    rms_x10 = rms16;
                    pk_x10 = pk16;
                }
                // Decimate 16 MS/s -> 4 MS/s (4-sample boxcar) so 4-protocol scan stays well under WDT.
                let rc_iq16 = core::slice::from_raw_parts(rc_16_ptr, rn);
                let out_n = (rn / 4).min(dec4_cap);
                let rc_iq4 = core::slice::from_raw_parts_mut(rc_4m_ptr, out_n);
                for (i, dst) in rc_iq4.iter_mut().enumerate() {
                    let b = &rc_iq16[i * 4..i * 4 + 4];
                    let si = b[0].i as i32 + b[1].i as i32 + b[2].i as i32 + b[3].i as i32;
                    let sq = b[0].q as i32 + b[1].q as i32 + b[2].q as i32 + b[3].q as i32;
                    *dst = RcIq::new((si / 4) as i16, (sq / 4) as i16);
                }
                hit = scan_rc_window_yielding(rc_iq4, 4_000_000, mhz as u16);
            }
        }

        free(pp_ptr as *mut c_void);
        free(rc_pp_ptr as *mut c_void);
        free(rc_16_ptr as *mut c_void);
        free(rc_4m_ptr as *mut c_void);

        let dt_ms = (bindings::esp_timer_get_time().saturating_sub(t0_us) / 1000) as u32;
        match hit {
            Some(r) => {
                let proto = match r.protocol {
                    RcProtocol::Dsmx => c"DSMX".as_ptr(),
                    RcProtocol::Fasst => c"FASST".as_ptr(),
                    RcProtocol::Afhds2a => c"AFHDS-2A".as_ptr(),
                    RcProtocol::FrskyD16 => c"FrSky-D16".as_ptr(),
                };
                printf(
                    c"rc scan: OK %lu MHz proto=%s tx_id=0x%08lx rssi=%d.%ddBFS snr=%d.%ddB cfo=%ldHz ch_cnt=%u dt=%lu ms hwm=%lu\n"
                        .as_ptr(),
                    mhz as c_ulong,
                    proto,
                    r.tx_id as c_ulong,
                    (r.rssi_dbfs_x10 / 10) as c_int,
                    (r.rssi_dbfs_x10.unsigned_abs() % 10) as c_uint,
                    (r.snr_db_x10 / 10) as c_int,
                    (r.snr_db_x10.unsigned_abs() % 10) as c_uint,
                    r.cfo_hz as c_int,
                    r.channels.valid_count as c_uint,
                    dt_ms as c_ulong,
                    stack_hwm_bytes() as c_ulong,
                );
            }
            None => {
                printf(
                    c"rc scan: no frame @ %lu MHz (n_pp=%lu win_off=%lu n_16m=%lu rms=%d.%ddBFS peak=%d.%ddBFS overruns=%lu dt=%lu ms hwm=%lu)\n"
                        .as_ptr(),
                    mhz as c_ulong,
                    n_pp as c_ulong,
                    win_off as c_ulong,
                    n_16m as c_ulong,
                    (rms_x10 / 10) as c_int,
                    (rms_x10.unsigned_abs() % 10) as c_uint,
                    (pk_x10 / 10) as c_int,
                    (pk_x10.unsigned_abs() % 10) as c_uint,
                    overruns as c_ulong,
                    dt_ms as c_ulong,
                    stack_hwm_bytes() as c_ulong,
                );
            }
        }
    }

    #[cfg(all(target_arch = "xtensa", openmac_target_esp32s3))]
    unsafe fn run_ism_esb(mhz: u32, rate_mbps: u8, ms: u32) {
        use openmac_ism24::gfsk::{GfskConfig, GfskDemodulator};
        use openmac_ism24::IqSample as IsmIq;
        use openmac_sdr::regs::DUMP_BURST_MAX_WORDS;
        use openmac_sdr::runtime::openmac_sdr_set_freq;

        let t0_us = bindings::esp_timer_get_time();
        let iq_ptr = alloc_psram_only(DUMP_BURST_MAX_WORDS, mem::size_of::<IsmIq>()) as *mut IsmIq;
        let bits_cap = 2048usize;
        let bits_ptr = alloc_psram_only(bits_cap, 1) as *mut u8;
        if iq_ptr.is_null() || bits_ptr.is_null() {
            if !iq_ptr.is_null() { free(iq_ptr as *mut c_void); }
            if !bits_ptr.is_null() { free(bits_ptr as *mut c_void); }
            printf(c"ism esb err: psram oom\n".as_ptr());
            return;
        }
        if openmac_sdr_set_freq(mhz) != 0 {
            printf(c"ism esb: warning - PLL may be out of window at %lu MHz\n".as_ptr(), mhz as c_ulong);
        }
        let gfsk = if rate_mbps == 2 {
            GfskConfig::esb_2m(16_000_000, 320_000, false)
        } else {
            GfskConfig::esb_1m(16_000_000, 200_000, false)
        };
        let Ok(gfsk_cfg) = gfsk else {
            free(iq_ptr as *mut c_void);
            free(bits_ptr as *mut c_void);
            printf(c"ism esb err: invalid GFSK config\n".as_ptr());
            return;
        };

        fn mk(i: i16, q: i16) -> IsmIq {
            IsmIq::new(i, q)
        }
        let bursts = (ms.max(1)).min(5);
        let mut best_snr_x10 = i16::MIN;
        let mut best_cfo = 0i32;
        let mut best_dev = 0u32;
        let mut best_bits = 0usize;
        let mut rms_x10 = -999;
        let mut pk_x10 = -999;
        let mut last_err: Option<*const c_char> = None;
        let demod = GfskDemodulator::new(gfsk_cfg);
        let bits = core::slice::from_raw_parts_mut(bits_ptr, bits_cap);

        for _ in 0..bursts {
            bindings::vTaskDelay(1);
            match capture_raw_16m_iq(DUMP_BURST_MAX_WORDS, mk, iq_ptr) {
                Ok((rn, r, p)) => {
                    if r > rms_x10 { rms_x10 = r; }
                    if p > pk_x10 { pk_x10 = p; }
                    let iq = core::slice::from_raw_parts(iq_ptr, rn);
                    if let Ok(st) = demod.demodulate_at_phase(iq, 0.5, bits, None) {
                        if st.snr_db_x10 > best_snr_x10 {
                            best_snr_x10 = st.snr_db_x10;
                            best_cfo = st.cfo_hz;
                            best_dev = st.peak_dev_hz;
                            best_bits = st.bits_written;
                        }
                    }
                }
                Err(e) => last_err = Some(e),
            }
        }
        free(iq_ptr as *mut c_void);
        free(bits_ptr as *mut c_void);

        let dt_ms = (bindings::esp_timer_get_time().saturating_sub(t0_us) / 1000) as u32;
        if best_snr_x10 == i16::MIN {
            printf(
                c"ism esb: capture failed @ %lu MHz (%uM err=%s)\n".as_ptr(),
                mhz as c_ulong,
                rate_mbps as c_uint,
                last_err.unwrap_or(c"no_data".as_ptr()),
            );
            return;
        }
        printf(
            c"ism esb: %lu MHz %uM bursts=%lu rms=%d.%ddBFS peak=%d.%ddBFS cfo=%ldHz dev=%luHz snr=%d.%ddB bits=%lu (no pipe addr configured; raw GFSK scan) dt=%lu ms hwm=%lu\n"
                .as_ptr(),
            mhz as c_ulong,
            rate_mbps as c_uint,
            bursts as c_ulong,
            (rms_x10 / 10) as c_int,
            (rms_x10.unsigned_abs() % 10) as c_uint,
            (pk_x10 / 10) as c_int,
            (pk_x10.unsigned_abs() % 10) as c_uint,
            best_cfo as c_int,
            best_dev as c_ulong,
            (best_snr_x10 / 10) as c_int,
            (best_snr_x10.unsigned_abs() % 10) as c_uint,
            best_bits as c_ulong,
            dt_ms as c_ulong,
            stack_hwm_bytes() as c_ulong,
        );
    }

    #[cfg(all(target_arch = "xtensa", openmac_target_esp32s3))]
    unsafe fn run_ism_ant(ch: u8, ms: u32) {
        use openmac_ism24::ant::{AntError, AntRx, PERIOD_4HZ_TICKS};
        use openmac_ism24::gfsk::GfskConfig;
        use openmac_ism24::IqSample as IsmIq;
        use openmac_sdr::regs::DUMP_BURST_MAX_WORDS;
        use openmac_sdr::runtime::openmac_sdr_set_freq;

        let t0_us = bindings::esp_timer_get_time();
        let mhz = 2400u32 + (ch as u32);
        let iq_ptr = alloc_psram_only(DUMP_BURST_MAX_WORDS, mem::size_of::<IsmIq>()) as *mut IsmIq;
        if iq_ptr.is_null() {
            printf(c"ism ant err: psram oom\n".as_ptr());
            return;
        }
        if openmac_sdr_set_freq(mhz) != 0 {
            printf(c"ism ant: warning - PLL may be out of window at %lu MHz\n".as_ptr(), mhz as c_ulong);
        }
        let Ok(gfsk_cfg) = GfskConfig::ant_1m(16_000_000, false) else {
            free(iq_ptr as *mut c_void);
            printf(c"ism ant err: invalid GFSK config\n".as_ptr());
            return;
        };
        fn mk(i: i16, q: i16) -> IsmIq {
            IsmIq::new(i, q)
        }
        let bursts = (ms.max(1)).min(5);
        let mut ant_rx = AntRx::new(PERIOD_4HZ_TICKS);
        let mut rms_x10 = -999;
        let mut pk_x10 = -999;
        let mut status_str = c"no_sync".as_ptr();
        for _ in 0..bursts {
            bindings::vTaskDelay(1);
            if let Ok((rn, r, p)) = capture_raw_16m_iq(DUMP_BURST_MAX_WORDS, mk, iq_ptr) {
                if r > rms_x10 { rms_x10 = r; }
                if p > pk_x10 { pk_x10 = p; }
                let iq = core::slice::from_raw_parts(iq_ptr, rn);
                match ant_rx.decode_ota_iq(iq, &gfsk_cfg) {
                    Ok((frame, st)) => {
                        printf(
                            c"ism ant: OK ch=%u (%lu MHz) dev=%u type=0x%02x cfo=%ldHz snr=%d.%ddB\n"
                                .as_ptr(),
                            ch as c_uint,
                            mhz as c_ulong,
                            frame.device_number as c_uint,
                            frame.device_type as c_uint,
                            st.cfo_hz as c_int,
                            (st.snr_db_x10 / 10) as c_int,
                            (st.snr_db_x10.unsigned_abs() % 10) as c_uint,
                        );
                        status_str = c"decoded".as_ptr();
                        break;
                    }
                    Err(AntError::NetworkKeyMismatch) => status_str = c"key_mismatch".as_ptr(),
                    Err(AntError::CrcMismatch) => status_str = c"crc_mismatch".as_ptr(),
                    Err(AntError::ChecksumMismatch) => status_str = c"csum_mismatch".as_ptr(),
                    Err(_) => {}
                }
            }
        }
        free(iq_ptr as *mut c_void);

        let dt_ms = (bindings::esp_timer_get_time().saturating_sub(t0_us) / 1000) as u32;
        printf(
            c"ism ant: ch=%u (%lu MHz) bursts=%lu rms=%d.%ddBFS peak=%d.%ddBFS result=%s (no ANT+ network key hardcoded) dt=%lu ms hwm=%lu\n"
                .as_ptr(),
            ch as c_uint,
            mhz as c_ulong,
            bursts as c_ulong,
            (rms_x10 / 10) as c_int,
            (rms_x10.unsigned_abs() % 10) as c_uint,
            (pk_x10 / 10) as c_int,
            (pk_x10.unsigned_abs() % 10) as c_uint,
            status_str,
            dt_ms as c_ulong,
            stack_hwm_bytes() as c_ulong,
        );
    }

    #[cfg(all(target_arch = "xtensa", openmac_target_esp32s3))]
    unsafe fn run_ntn_scan(mhz: u32, ms: u32) {
        use openmac_ntn::{demodulate_ira_burst, Iq16, MssModemConfig, NtnError, PreambleLen};
        use openmac_sdr::runtime::{openmac_sdr_pingpong_capture_1p92m, openmac_sdr_set_freq};

        let t0_us = bindings::esp_timer_get_time();
        let max_pp = (ms as usize) * 1_920;
        let pp_ptr = alloc_psram_only(max_pp, mem::size_of::<[i16; 2]>()) as *mut [i16; 2];
        let max_200k = (ms as usize) * 200 + 16;
        let iq200_ptr = alloc_psram_only(max_200k, mem::size_of::<Iq16>()) as *mut Iq16;
        if pp_ptr.is_null() || iq200_ptr.is_null() {
            if !pp_ptr.is_null() { free(pp_ptr as *mut c_void); }
            if !iq200_ptr.is_null() { free(iq200_ptr as *mut c_void); }
            printf(c"ntn scan err: psram oom\n".as_ptr());
            return;
        }
        if openmac_sdr_set_freq(mhz) != 0 {
            printf(c"ntn scan: warning - PLL may be out of window at %lu MHz\n".as_ptr(), mhz as c_ulong);
        }
        bindings::vTaskDelay(1);
        let mut overruns: u32 = 0;
        let rc = openmac_sdr_pingpong_capture_1p92m(pp_ptr, max_pp, ms, &mut overruns);
        if rc < 0 {
            free(pp_ptr as *mut c_void);
            free(iq200_ptr as *mut c_void);
            printf(
                c"ntn scan cap err: %s (rc=%d overruns=%lu)\n".as_ptr(),
                pingpong_err_str(rc),
                rc as c_int,
                overruns as c_ulong,
            );
            return;
        }
        let n = (rc as usize).min(max_pp);
        let pp = core::slice::from_raw_parts(pp_ptr, n);
        let rms_x10 = rms_dbfs_x10(pp);
        let pk_x10 = peak_dbfs_x10(pp);

        // Decimate 1.92 MS/s -> 200 kS/s (boxcar average over 9-10 samples).
        // Ping-pong ALREADY negates Q, so `invert_q = false`.
        let out_n = ((n as u64) * 200 / 1_920) as usize;
        let out_n = out_n.min(max_200k);
        let iq200 = core::slice::from_raw_parts_mut(iq200_ptr, out_n);
        for (i, dst) in iq200.iter_mut().enumerate() {
            let start = ((i as u64) * 1_920 / 200) as usize;
            let end = ((((i + 1) as u64) * 1_920 / 200) as usize).min(n).max(start + 1);
            let mut si: i64 = 0;
            let mut sq: i64 = 0;
            for p in &pp[start..end] {
                si += p[0] as i64;
                sq += p[1] as i64;
            }
            let cnt = (end - start) as i64;
            *dst = Iq16::new((si / cnt) as i16, (sq / cnt) as i16);
        }

        let cfg = MssModemConfig {
            sample_rate_hz: 200_000.0,
            preamble_len: PreambleLen::Short16,
            invert_q: false,
            max_doppler_search_hz: 40_000.0,
        };
        let burst_msg = match demodulate_ira_burst(iq200, &cfg) {
            Ok(res) => {
                printf(
                    c"ntn scan burst: OK sat=%u beam=%u doppler=%ldHz drift=%ldHz/s uw=%.2f\n"
                        .as_ptr(),
                    res.payload.sat_id as c_uint,
                    res.payload.beam_id as c_uint,
                    res.est_doppler_hz as c_int,
                    res.est_drift_hz_s as c_int,
                    res.uw_corr_score as core::ffi::c_double,
                );
                c"decoded".as_ptr()
            }
            Err(NtnError::SyncNotFound) => c"no_sync".as_ptr(),
            Err(NtnError::FecUncorrectable) => c"bch_fail".as_ptr(),
            Err(_) => c"demod_err".as_ptr(),
        };

        free(pp_ptr as *mut c_void);
        free(iq200_ptr as *mut c_void);

        let dt_ms = (bindings::esp_timer_get_time().saturating_sub(t0_us) / 1000) as u32;
        printf(
            c"ntn scan: n256 %lu MHz n_pp=%lu n_200k=%lu rms=%d.%ddBFS peak=%d.%ddBFS mss_burst=%s overruns=%lu dt=%lu ms hwm=%lu\n"
                .as_ptr(),
            mhz as c_ulong,
            n as c_ulong,
            out_n as c_ulong,
            (rms_x10 / 10) as c_int,
            (rms_x10.unsigned_abs() % 10) as c_uint,
            (pk_x10 / 10) as c_int,
            (pk_x10.unsigned_abs() % 10) as c_uint,
            burst_msg,
            overruns as c_ulong,
            dt_ms as c_ulong,
            stack_hwm_bytes() as c_ulong,
        );
    }

    unsafe extern "C" fn radio_scan_task(arg: *mut c_void) {
        let job = &mut *(arg as *mut RadioJob);
        #[cfg(all(target_arch = "xtensa", openmac_target_esp32s3))]
        match job.kind {
            RadioJobKind::ElrsScan => run_elrs_scan(job.mhz, job.ms),
            RadioJobKind::RcScan => run_rc_scan(job.mhz, job.ms),
            RadioJobKind::IsmEsb { rate_mbps } => run_ism_esb(job.mhz, rate_mbps, job.ms),
            RadioJobKind::IsmAnt { ch } => run_ism_ant(ch, job.ms),
            RadioJobKind::NtnScan => run_ntn_scan(job.mhz, job.ms),
        }
        #[cfg(not(all(target_arch = "xtensa", openmac_target_esp32s3)))]
        {
            let _ = job;
            printf(c"radio scan: ESP32-S3 target only\n".as_ptr());
        }
        *S_LAST_TASK_HWM.get() = stack_hwm_bytes();
        job.done.store(true, Ordering::Release);
        bindings::vTaskDelete(ptr::null_mut());
    }

    unsafe fn run_transient_radio_job(kind: RadioJobKind, mhz: u32, ms: u32, label: *const c_char) {
        if S_RADIO_RUNNING.swap(true, Ordering::AcqRel) {
            printf(c"%s: another radio scan is running\n".as_ptr(), label);
            return;
        }
        let job_ptr = calloc(1, mem::size_of::<RadioJob>()) as *mut RadioJob;
        if job_ptr.is_null() {
            S_RADIO_RUNNING.store(false, Ordering::Release);
            printf(c"%s: oom\n".as_ptr(), label);
            return;
        }
        ptr::write(
            job_ptr,
            RadioJob {
                kind,
                mhz,
                ms,
                done: AtomicBool::new(false),
            },
        );
        let core_id = if cfg!(openmac_target_esp32s3) {
            1
        } else {
            bindings::APP_TSK_NO_AFFINITY
        };
        let created = bindings::xTaskCreatePinnedToCore(
            Some(radio_scan_task),
            c"radio_scan".as_ptr(),
            RADIO_TASK_STACK,
            job_ptr as *mut c_void,
            4,
            ptr::null_mut(),
            core_id,
        );
        if created != bindings::APP_PD_PASS {
            let largest = heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
            free(job_ptr as *mut c_void);
            S_RADIO_RUNNING.store(false, Ordering::Release);
            printf(
                c"%s: task create failed (largest_int=%lu need=%lu)\n".as_ptr(),
                label,
                largest as c_ulong,
                RADIO_TASK_STACK as c_ulong,
            );
            return;
        }
        let mut waited = 0u32;
        while !(*job_ptr).done.load(Ordering::Acquire) && waited < 30_000 {
            bindings::vTaskDelay(pd_ms_to_ticks(10).max(1));
            waited += 10;
        }
        if !(*job_ptr).done.load(Ordering::Acquire) {
            printf(c"%s: timeout after %lu ms\n".as_ptr(), label, waited as c_ulong);
            return;
        }
        bindings::vTaskDelay(pd_ms_to_ticks(20).max(2));
        free(job_ptr as *mut c_void);
        S_RADIO_RUNNING.store(false, Ordering::Release);
    }

    #[inline(never)]
    pub unsafe fn cli_handle_elrs(argc: usize, argv: &[*mut c_char; 8]) {
        use openmac_elrs::{BandProfile, BAND_2G4, BAND_433, BAND_868, BAND_915};
        if argc < 2 || strcmp(argv[1], c"status".as_ptr()) == 0 {
            printf(
                c"elrs: native=2.4GHz(2400..=2483MHz,LoRa+FLRC) subghz=433/868/915MHz(host-IQ-only) tx_enabled=0 (rx-only) cli_hwm=%lu\n"
                    .as_ptr(),
                stack_hwm_bytes() as c_ulong,
            );
        } else if strcmp(argv[1], c"bands".as_ptr()) == 0 {
            let bands: [&BandProfile; 4] = [&BAND_2G4, &BAND_915, &BAND_868, &BAND_433];
            for b in bands {
                printf(
                    c"  %s: %lu..=%lu MHz s3=%d sf=%u..=%u lora_bws=%lu flrc_rates=%lu\n".as_ptr(),
                    {
                        let _ = b.name;
                        match b.id {
                            openmac_elrs::BandId::Band2G4 => c"2.4GHz".as_ptr(),
                            openmac_elrs::BandId::Band915 => c"915MHz".as_ptr(),
                            openmac_elrs::BandId::Band868 => c"868MHz".as_ptr(),
                            openmac_elrs::BandId::Band433 => c"433MHz".as_ptr(),
                        }
                    },
                    (b.freq_min_hz / 1_000_000) as c_ulong,
                    (b.freq_max_hz / 1_000_000) as c_ulong,
                    if b.esp32s3_supported { 1 } else { 0 } as c_int,
                    b.lora_sf_min as c_uint,
                    b.lora_sf_max as c_uint,
                    b.lora_bandwidths_hz.len() as c_ulong,
                    b.flrc_bitrates_bps.len() as c_ulong,
                );
            }
        } else if strcmp(argv[1], c"scan".as_ptr()) == 0 && argc >= 3 {
            let mhz = atoi(argv[2]).max(0) as u32;
            let ms = if argc >= 4 {
                (atoi(argv[3]).max(1) as u32).min(40)
            } else {
                20
            };
            let profile = if (433..=435).contains(&mhz) {
                Some(&BAND_433)
            } else if (863..=870).contains(&mhz) {
                Some(&BAND_868)
            } else if (902..=928).contains(&mhz) {
                Some(&BAND_915)
            } else if (2400..=2483).contains(&mhz) {
                Some(&BAND_2G4)
            } else {
                None
            };
            match profile {
                Some(b) => {
                    if b.check_esp32s3_tuning().is_err() {
                        printf(
                            c"elrs scan: UNSUPPORTED %lu MHz (%lu..=%lu MHz sub-GHz is host-IQ only; outside ESP32-S3 2.0..=2.8 GHz RFPLL)\n"
                                .as_ptr(),
                            mhz as c_ulong,
                            (b.freq_min_hz / 1_000_000) as c_ulong,
                            (b.freq_max_hz / 1_000_000) as c_ulong,
                        );
                        return;
                    }
                    run_transient_radio_job(RadioJobKind::ElrsScan, mhz, ms, c"elrs scan".as_ptr());
                }
                None => {
                    printf(
                        c"elrs scan: UNSUPPORTED %lu MHz (supported live: 2400..=2483 MHz)\n"
                            .as_ptr(),
                        mhz as c_ulong,
                    );
                }
            }
        } else {
            printf(c"usage: elrs status | bands | scan <mhz> [ms]\n".as_ptr());
        }
    }

    #[inline(never)]
    pub unsafe fn cli_handle_rc(argc: usize, argv: &[*mut c_char; 8]) {
        use openmac_rc::ISM_24_BAND;
        if argc < 2 || strcmp(argv[1], c"status".as_ptr()) == 0 {
            printf(
                c"rc: band=%u..=%uMHz max_rate=%luMS/s s3=%d protocols=DSMX/FASST/AFHDS-2A/FrSky-D16 tx_enabled=0 (rx-only) cli_hwm=%lu\n"
                    .as_ptr(),
                ISM_24_BAND.min_freq_mhz as c_uint,
                ISM_24_BAND.max_freq_mhz as c_uint,
                (ISM_24_BAND.max_iq_rate_hz / 1_000_000) as c_ulong,
                if ISM_24_BAND.esp32s3_supported { 1 } else { 0 } as c_int,
                stack_hwm_bytes() as c_ulong,
            );
        } else if strcmp(argv[1], c"scan".as_ptr()) == 0 && argc >= 3 {
            let mhz = atoi(argv[2]).max(0) as u32;
            let ms = if argc >= 4 {
                (atoi(argv[3]).max(1) as u32).min(40)
            } else {
                20
            };
            if mhz > u16::MAX as u32 || !ISM_24_BAND.contains_mhz(mhz as u16) {
                printf(
                    c"rc scan: UNSUPPORTED %lu MHz (expected 2400..=2483 MHz)\n".as_ptr(),
                    mhz as c_ulong,
                );
                return;
            }
            run_transient_radio_job(RadioJobKind::RcScan, mhz, ms, c"rc scan".as_ptr());
        } else {
            printf(c"usage: rc status | scan <mhz> [ms]\n".as_ptr());
        }
    }

    #[inline(never)]
    pub unsafe fn cli_handle_ism(argc: usize, argv: &[*mut c_char; 8]) {
        use openmac_ism24::ant::ANT_PLUS_RF_CHANNEL;
        use openmac_ism24::{is_esp32s3_freq_supported, ISM24_BAND, TX_LAB_ENABLED};
        if argc < 2 || strcmp(argv[1], c"status".as_ptr()) == 0 {
            printf(
                c"ism: band=%u..=%uMHz s3=%d modes=ESB(1/2M),ANT+(1M) tx_lab=%d (rx-only) cli_hwm=%lu\n"
                    .as_ptr(),
                ISM24_BAND.start_mhz as c_uint,
                ISM24_BAND.end_mhz as c_uint,
                if ISM24_BAND.esp32s3_supported { 1 } else { 0 } as c_int,
                if TX_LAB_ENABLED { 1 } else { 0 } as c_int,
                stack_hwm_bytes() as c_ulong,
            );
        } else if strcmp(argv[1], c"esb".as_ptr()) == 0 && argc >= 3 {
            let mhz = atoi(argv[2]).max(0) as u32;
            let rate_mbps = if argc >= 4 && atoi(argv[3]) == 2 { 2u8 } else { 1u8 };
            let ms = if argc >= 5 {
                (atoi(argv[4]).max(1) as u32).min(40)
            } else {
                20
            };
            if mhz > u16::MAX as u32 || !is_esp32s3_freq_supported(mhz as u16) {
                printf(
                    c"ism esb: UNSUPPORTED %lu MHz (expected 2400..=2483 MHz)\n".as_ptr(),
                    mhz as c_ulong,
                );
                return;
            }
            run_transient_radio_job(RadioJobKind::IsmEsb { rate_mbps }, mhz, ms, c"ism esb".as_ptr());
        } else if strcmp(argv[1], c"ant".as_ptr()) == 0 {
            let ch = if argc >= 3 {
                atoi(argv[2]).clamp(0, 125) as u8
            } else {
                ANT_PLUS_RF_CHANNEL
            };
            let ms = if argc >= 4 {
                (atoi(argv[3]).max(1) as u32).min(40)
            } else {
                20
            };
            let mhz = 2400u16 + (ch as u16);
            if !is_esp32s3_freq_supported(mhz) {
                printf(
                    c"ism ant: UNSUPPORTED ch=%u (%u MHz; expected 2400..=2483 MHz)\n".as_ptr(),
                    ch as c_uint,
                    mhz as c_uint,
                );
                return;
            }
            run_transient_radio_job(RadioJobKind::IsmAnt { ch }, mhz as u32, ms, c"ism ant".as_ptr());
        } else {
            printf(c"usage: ism status | esb <mhz> [1|2] [ms] | ant [ch] [ms]\n".as_ptr());
        }
    }

    #[inline(never)]
    pub unsafe fn cli_handle_dect(argc: usize, argv: &[*mut c_char; 8]) {
        use openmac_dect::band::{ALL_DECT_BANDS, EU_DECT_BAND};
        use openmac_dect::{ESP32S3_SUPPORTED, TX_LAB_ENABLED};
        if argc < 2 || strcmp(argv[1], c"status".as_ptr()) == 0 {
            printf(
                c"dect: s3=%d tx_lab=%d (1880..=1930 MHz sits below ESP32-S3 2000..=2800 MHz RFPLL; host IQ only)\n"
                    .as_ptr(),
                if ESP32S3_SUPPORTED { 1 } else { 0 } as c_int,
                if TX_LAB_ENABLED { 1 } else { 0 } as c_int,
            );
        } else if strcmp(argv[1], c"bands".as_ptr()) == 0 {
            for b in &ALL_DECT_BANDS {
                printf(c"  ".as_ptr());
                print_str_slice(b.name);
                printf(
                    c" spacing=%lukHz carriers=%u s3=%d\n".as_ptr(),
                    b.carrier_spacing_khz as c_ulong,
                    b.carrier_count as c_uint,
                    if b.esp32s3_supported { 1 } else { 0 } as c_int,
                );
            }
        } else if strcmp(argv[1], c"scan".as_ptr()) == 0 {
            let _ = EU_DECT_BAND.check_esp32s3_tune();
            printf(
                c"dect scan: UNSUPPORTED (1880..=1930 MHz is outside ESP32-S3 native 2000..=2800 MHz RFPLL; host IQ only)\n"
                    .as_ptr(),
            );
        } else {
            printf(c"usage: dect status | bands | scan\n".as_ptr());
        }
    }

    #[inline(never)]
    pub unsafe fn cli_handle_ntn(argc: usize, argv: &[*mut c_char; 8]) {
        use openmac_ntn::{
            OrbitProfile, ALL_BANDS, BAND_INMARSAT_BGAN_L, BAND_IRIDIUM_L, BAND_N255_L,
            BAND_N256_S, ESP32S3_DIV56_MAX_MHZ, ESP32S3_DIV56_MIN_MHZ,
        };
        if argc < 2 || strcmp(argv[1], c"status".as_ptr()) == 0 {
            printf(
                c"ntn: s3_div56=%u..=%uMHz n256_dl=1 lband=host-IQ-only tx_enabled=0 (rx-only) cli_hwm=%lu\n"
                    .as_ptr(),
                ESP32S3_DIV56_MIN_MHZ as c_uint,
                ESP32S3_DIV56_MAX_MHZ as c_uint,
                stack_hwm_bytes() as c_ulong,
            );
        } else if strcmp(argv[1], c"bands".as_ptr()) == 0 {
            for b in &ALL_BANDS {
                printf(c"  ".as_ptr());
                print_str_slice(b.name);
                printf(
                    c" DL=%u..%uMHz UL=%u..%uMHz dl_s3=%d ul_s3=%d\n".as_ptr(),
                    b.dl_min_mhz as c_uint,
                    b.dl_max_mhz as c_uint,
                    b.ul_min_mhz as c_uint,
                    b.ul_max_mhz as c_uint,
                    if b.dl_esp32s3_supported { 1 } else { 0 } as c_int,
                    if b.ul_esp32s3_supported { 1 } else { 0 } as c_int,
                );
            }
        } else if strcmp(argv[1], c"orbit".as_ptr()) == 0 && argc >= 4 {
            let prof = if strcmp(argv[2], c"leo600".as_ptr()) == 0 {
                OrbitProfile::Leo600km
            } else if strcmp(argv[2], c"leo1200".as_ptr()) == 0 {
                OrbitProfile::Leo1200km
            } else if strcmp(argv[2], c"meo8000".as_ptr()) == 0 {
                OrbitProfile::Meo8000km
            } else if strcmp(argv[2], c"geo".as_ptr()) == 0 {
                OrbitProfile::Geo35786km
            } else {
                printf(c"usage: ntn orbit <leo600|leo1200|meo8000|geo> <freq_mhz>\n".as_ptr());
                return;
            };
            let freq_mhz = atoi(argv[3]).max(1) as f64;
            let carrier_hz = freq_mhz * 1.0e6;
            let v_mps = prof.orbital_speed_m_s();
            let period_s = prof.orbital_period_s();
            let dop_0 = prof.max_doppler_hz(carrier_hz, 0.0);
            let dop_10 = prof.max_doppler_hz(carrier_hz, 10.0);
            let (rtt_min, rtt_max) = prof.service_rtt_range_ms();
            printf(
                c"ntn orbit %s @ %lu MHz: alt=%lukm speed=%lum/s period=%lus doppler_0deg=+/-%ldHz doppler_10deg=+/-%ldHz rtt=%lu.%lu..%lu.%lums t430=%us k_off=%ums\n"
                    .as_ptr(),
                argv[2],
                freq_mhz as c_ulong,
                (prof.altitude_m() / 1000.0) as c_ulong,
                v_mps as c_ulong,
                period_s as c_ulong,
                dop_0 as c_int,
                dop_10 as c_int,
                rtt_min as c_ulong,
                ((rtt_min * 10.0) as c_ulong) % 10,
                rtt_max as c_ulong,
                ((rtt_max * 10.0) as c_ulong) % 10,
                prof.ul_sync_validity_s() as c_uint,
                prof.typical_k_offset_ms() as c_uint,
            );
        } else if strcmp(argv[1], c"scan".as_ptr()) == 0 && argc >= 3 {
            let mhz = atoi(argv[2]).max(0) as u32;
            let ms = if argc >= 4 {
                (atoi(argv[3]).max(1) as u32).min(40)
            } else {
                20
            };
            let f = mhz as f64;
            if BAND_N256_S.require_esp32s3_dl(f).is_ok() {
                run_transient_radio_job(RadioJobKind::NtnScan, mhz, ms, c"ntn scan".as_ptr());
            } else if BAND_IRIDIUM_L.dl_contains_mhz(f)
                || BAND_N255_L.dl_contains_mhz(f)
                || BAND_N255_L.ul_contains_mhz(f)
                || BAND_INMARSAT_BGAN_L.dl_contains_mhz(f)
                || BAND_INMARSAT_BGAN_L.ul_contains_mhz(f)
            {
                printf(
                    c"ntn scan: UNSUPPORTED %lu MHz (L-band MSS/n255 1525..=1660.5 MHz is outside ESP32-S3 5/6 divider 2000..=2200 MHz; host IQ only)\n"
                        .as_ptr(),
                    mhz as c_ulong,
                );
            } else {
                printf(
                    c"ntn scan: UNSUPPORTED %lu MHz (live DL scan supported on n256 S-band 2170..=2200 MHz)\n"
                        .as_ptr(),
                    mhz as c_ulong,
                );
            }
        } else {
            printf(
                c"usage: ntn status | bands | orbit <leo600|leo1200|meo8000|geo> <freq_mhz> | scan <mhz> [ms]\n"
                    .as_ptr(),
            );
        }
    }

    #[inline(never)]
    pub unsafe fn cli_handle_dvbt(argc: usize, argv: &[*mut c_char; 8]) {
        use openmac_dvbt::{DvbtBand, DvbtBandwidth};
        if argc < 2 || strcmp(argv[1], c"status".as_ptr()) == 0 {
            printf(
                c"dvbt: s3_rf=0 (VHF/UHF outside 2.0..=2.8 GHz RFPLL) baseband_fits_16msps=1 (6.857/8.000/9.143 MS/s via ext downconverter) tx_enabled=0\n"
                    .as_ptr(),
            );
        } else if strcmp(argv[1], c"bands".as_ptr()) == 0 {
            let bands = [
                (c"VHF-Band-III".as_ptr(), DvbtBand::VhfBandIII),
                (c"UHF".as_ptr(), DvbtBand::Uhf),
                (c"UHF-AU".as_ptr(), DvbtBand::UhfAu),
            ];
            for (name, b) in bands {
                printf(
                    c"  %s: %lu..=%lu MHz s3_rf=%d default_bw=%luMHz\n".as_ptr(),
                    name,
                    (b.min_freq_hz() / 1_000_000) as c_ulong,
                    (b.max_freq_hz() / 1_000_000) as c_ulong,
                    if b.esp32s3_supported() { 1 } else { 0 } as c_int,
                    (b.default_bandwidth().bandwidth_hz() / 1_000_000) as c_ulong,
                );
            }
            for bw in [DvbtBandwidth::Bw6M, DvbtBandwidth::Bw7M, DvbtBandwidth::Bw8M] {
                let fs = bw.sample_rate_hz();
                let fs_ksps = fs.saturating_add(500) / 1_000;
                printf(
                    c"  BW=%luMHz fs=%lu.%03lu MS/s fits_16msps=%d\n".as_ptr(),
                    (bw.bandwidth_hz() / 1_000_000) as c_ulong,
                    (fs_ksps / 1_000) as c_ulong,
                    (fs_ksps % 1_000) as c_ulong,
                    if bw.baseband_fits_esp32s3_dump_engine() { 1 } else { 0 } as c_int,
                );
            }
        } else if strcmp(argv[1], c"scan".as_ptr()) == 0 {
            printf(
                c"dvbt scan: UNSUPPORTED native RF (VHF 174..=230 MHz / UHF 470..=862 MHz outside ESP32-S3 2.0..=2.8 GHz RFPLL); 6.857/8.000/9.143 MS/s baseband fits 16 MS/s dump engine behind an external downconverter\n"
                    .as_ptr(),
            );
        } else {
            printf(c"usage: dvbt status | bands | scan\n".as_ptr());
        }
    }
}
