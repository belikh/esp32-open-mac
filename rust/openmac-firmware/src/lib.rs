#![cfg_attr(all(not(test), any(target_arch = "xtensa", target_os = "none")), no_std)]

pub use openmac_coex;
pub use openmac_crypto;
pub use openmac_csi;
#[cfg(any(target_arch = "xtensa", target_os = "none"))]
pub use openmac_csi::csi::device as csi_device;
#[cfg(any(target_arch = "xtensa", target_os = "none"))]
pub use openmac_csi::stream::device as aquila_stream_device;
pub use openmac_hal;
pub use openmac_idf_sys;
pub use openmac_phy;
pub use openmac_ble;
pub use openmac_sdr;
pub use openmac_wifi;
#[cfg(feature = "app")]
pub use openmac_app;
pub use rust_crate;
#[cfg(any(target_arch = "xtensa", target_os = "none"))]
pub use rust_crate::interface::device as mac_interface;

#[cfg(all(any(target_arch = "xtensa", target_os = "none"), not(feature = "app")))]
pub mod netif_fallback {
    use core::ffi::c_void;
    use openmac_wifi::bindings::rs_mac_interface_type_t;

    #[no_mangle]
    pub extern "C" fn openmac_netif_up(interface: rs_mac_interface_type_t) {
        if interface == openmac_wifi::bindings::rs_mac_interface_type_t_MESH_1_MAC_INTERFACE_TYPE {
            unsafe {
                openmac_wifi::wifi_api::openmac_wifi_notify_mesh_link(true);
            }
        }
    }

    #[no_mangle]
    pub extern "C" fn openmac_netif_down(interface: rs_mac_interface_type_t) {
        if interface == openmac_wifi::bindings::rs_mac_interface_type_t_MESH_1_MAC_INTERFACE_TYPE {
            unsafe {
                openmac_wifi::wifi_api::openmac_wifi_notify_mesh_link(false);
            }
        }
    }

    #[no_mangle]
    pub unsafe extern "C" fn openmac_netif_receive(
        interface: rs_mac_interface_type_t,
        buffer: *mut c_void,
        len: usize,
    ) {
        let _ = openmac_wifi::wifi_api::openmac_wifi_deliver_rx_internal(interface, buffer, len);
    }
}

#[cfg(all(any(target_arch = "xtensa", target_os = "none"), not(feature = "app")))]
pub use netif_fallback::*;

#[cfg(all(not(test), any(target_arch = "xtensa", target_os = "none")))]
#[panic_handler]
fn panic(info: &core::panic::PanicInfo) -> ! {
    extern "C" {
        fn printf(fmt: *const core::ffi::c_char, ...) -> core::ffi::c_int;
    }
    rust_crate::ffi::log_msg(1, "openmac_rs", "fatal panic in openmac Rust firmware");
    if let Some(loc) = info.location() {
        let f = loc.file();
        unsafe {
            printf(
                c"E (openmac_rs) panic at %.*s:%lu:%lu\n".as_ptr(),
                f.len() as core::ffi::c_int,
                f.as_ptr(),
                loc.line() as core::ffi::c_ulong,
                loc.column() as core::ffi::c_ulong,
            );
        }
    }
    loop {}
}
