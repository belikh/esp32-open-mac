# Zero-Blob Bluetooth Component Override

This empty component overrides ESP-IDF's `bt` component so Espressif's
proprietary Bluetooth blobs (`libbtdm_app.a` and `libbtbb.a`) can never enter
the link.

Pure-Rust BLE 5.0 controller, link layer, and GATT server live in
`rust/openmac-ble`, and clean-room BT baseband / Coex PTI live in
`rust/openmac-phy/src/btbb.rs`.
