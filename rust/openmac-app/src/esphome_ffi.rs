//! C FFI dispatchers exposing existing `openmac-app` radio handlers to ESPHome components.

#[cfg(openmac_has_app_bindings)]
pub mod device {
    use core::ffi::{c_char, c_int};
    use core::ptr;

    const MAX_ARGV: usize = 8;

    /// Copy up to `MAX_ARGV` non-null C string pointers into a fixed stack array.
    ///
    /// # Safety
    /// When `argc > 0`, `argv` must point to at least `argc` readable pointers.
    unsafe fn pack_argv8(argc: c_int, argv: *const *const c_char) -> (usize, [*mut c_char; MAX_ARGV]) {
        let mut out = [ptr::null_mut(); MAX_ARGV];
        if argc <= 0 || argv.is_null() {
            return (0, out);
        }
        let n = (argc as usize).min(MAX_ARGV);
        let mut count = 0;
        while count < n {
            let p = *argv.add(count);
            if p.is_null() {
                break;
            }
            out[count] = p as *mut c_char;
            count += 1;
        }
        (count, out)
    }

    /// Execute an `lte` subcommand (`status`, `bands`, `mib`, `sib`, `loopback`, ...).
    ///
    /// # Safety
    /// `argv` must be valid for `argc` pointers to NUL-terminated C strings.
    #[no_mangle]
    pub unsafe extern "C" fn openmac_lte_exec(argc: c_int, argv: *const *const c_char) {
        let (n, packed) = pack_argv8(argc, argv);
        crate::lte_cli::device::cli_handle_lte(n, &packed[..n]);
    }

    /// Execute an `elrs` subcommand (`status`, `bands`, `scan`).
    ///
    /// # Safety
    /// `argv` must be valid for `argc` pointers to NUL-terminated C strings.
    #[no_mangle]
    pub unsafe extern "C" fn openmac_elrs_exec(argc: c_int, argv: *const *const c_char) {
        let (n, packed) = pack_argv8(argc, argv);
        crate::radio_cli::device::cli_handle_elrs(n, &packed);
    }

    /// Execute an `rc` subcommand (`status`, `scan`).
    ///
    /// # Safety
    /// `argv` must be valid for `argc` pointers to NUL-terminated C strings.
    #[no_mangle]
    pub unsafe extern "C" fn openmac_rc_exec(argc: c_int, argv: *const *const c_char) {
        let (n, packed) = pack_argv8(argc, argv);
        crate::radio_cli::device::cli_handle_rc(n, &packed);
    }

    /// Execute an `ism` subcommand (`status`, `esb`, `ant`).
    ///
    /// # Safety
    /// `argv` must be valid for `argc` pointers to NUL-terminated C strings.
    #[no_mangle]
    pub unsafe extern "C" fn openmac_ism_exec(argc: c_int, argv: *const *const c_char) {
        let (n, packed) = pack_argv8(argc, argv);
        crate::radio_cli::device::cli_handle_ism(n, &packed);
    }

    /// Execute a `dect` subcommand (`status`, `bands`, `scan`).
    ///
    /// # Safety
    /// `argv` must be valid for `argc` pointers to NUL-terminated C strings.
    #[no_mangle]
    pub unsafe extern "C" fn openmac_dect_exec(argc: c_int, argv: *const *const c_char) {
        let (n, packed) = pack_argv8(argc, argv);
        crate::radio_cli::device::cli_handle_dect(n, &packed);
    }

    /// Execute an `ntn` subcommand (`status`, `bands`, `orbit`, `scan`).
    ///
    /// # Safety
    /// `argv` must be valid for `argc` pointers to NUL-terminated C strings.
    #[no_mangle]
    pub unsafe extern "C" fn openmac_ntn_exec(argc: c_int, argv: *const *const c_char) {
        let (n, packed) = pack_argv8(argc, argv);
        crate::radio_cli::device::cli_handle_ntn(n, &packed);
    }

    /// Execute a `dvbt` subcommand (`status`, `bands`, `scan`).
    ///
    /// # Safety
    /// `argv` must be valid for `argc` pointers to NUL-terminated C strings.
    #[no_mangle]
    pub unsafe extern "C" fn openmac_dvbt_exec(argc: c_int, argv: *const *const c_char) {
        let (n, packed) = pack_argv8(argc, argv);
        crate::radio_cli::device::cli_handle_dvbt(n, &packed);
    }
}
