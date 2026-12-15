# Pure-Rust openmac-ble + openmac-phy::btbb replace Espressif's proprietary
# Bluetooth blobs (libbtdm_app.a / libbtbb.a).
# Keep esp_timer in REQUIRES because IDF's esp_hid inherits esp_timer transitively via bt.
idf_component_register(REQUIRES esp_timer)
