---
title: GATT server, ATT, and C ABI
summary: L2CAP ACL reassembly, fixed-MTU ATT PDU state machine, attribute database encoding, notification pipeline, and C-ABI surface of openmac-ble.
section: ble
order: 50
icon: code
audience: developers
status: stable
---

`rust/openmac-ble/src/gatt.rs` implements a `#![no_std]` L2CAP multiplexer, ATT protocol state machine, and 12-handle GATT attribute database fixed at `ATT_MTU = 23` bytes, paired with `11` `extern "C"` entry points across `openmac-ble`.

## L2CAP framing and ACL RX reassembly

`openmac-ble` sets `ATT_MTU = 23` bytes so every ATT response plus its 4-byte L2CAP header (`23 + 4 = 27` bytes) fits inside a single unencrypted BLE 1M Data Channel PDU (`LLID = 2`) with zero TX fragmentation.

On the receive side, `GattServer::handle_acl_pdu(llid, payload, out_l2cap, out_ntf)` supports multi-fragment ACL reassembly into a 64-byte internal buffer (`rx_buf: [u8; 64]`) across L2CAP Start (`LLID = 2`) and Continuation (`LLID = 1`) packets:

```text title="L2CAP ACL PDU header and reassembly state (rust/openmac-ble/src/gatt.rs)"
LLID = 2 (Start):        [ l2_len_lo | l2_len_hi | cid_lo | cid_hi | fragment[0..] ]
LLID = 1 (Continuation): [ fragment[k..] -> appended up to rx_expected <= 64 bytes ]
```

1. When `llid == 2`, read the 2-byte little-endian `l2_len` (`payload[0..2]`) and 2-byte `l2_cid` (`payload[2..4]`). If `payload.len() < 4`, `l2_len == 0`, or `l2_len > 64`, reset `rx_expected = 0` and `rx_len = 0` and return `(0, 0)`. Otherwise copy `&payload[4..]` up to `l2_len` bytes into `rx_buf`, setting `rx_expected = l2_len` and `rx_cid = l2_cid`.
2. When `llid == 1`, return `(0, 0)` immediately if `rx_expected == 0`, else append up to `rx_expected - rx_len` bytes from `payload` into `rx_buf`.
3. Once `rx_len >= rx_expected`, snapshot `total = rx_expected` and `cid = rx_cid`, reset `rx_expected = 0` and `rx_len = 0`, and dispatch by `cid`.

Any stray `LLID = 1` continuation packet arriving before a valid `LLID = 2` start frame (`rx_expected == 0`), or any `LLID = 2` frame declaring `l2_len > 64`, clears partial reassembly state immediately without triggering `GattServer` handlers. Multi-fragment support lets centrals split long `ATT_READ_BY_GROUP_TYPE_REQ` or `ATT_WRITE_REQ` requests if desired, while server responses always fit inside one unfragmented `27`-byte PDU.

| `L2CAP` CID | Constant | Handling |
| --- | --- | --- |
| `0x0004` | `L2CAP_CID_ATT` | Copies `rx_buf[..total]` into a 64-byte stack PDU buffer and calls `handle_att_pdu()`. |
| `0x0005` | `L2CAP_CID_LE_SIGNALING` | When `total >= 4` and opcode is `0x02`, `0x04`, `0x06`, `0x08`, `0x0a`, `0x12`, `0x14`, or `0x17`, returns Command Reject (`[0x01, id, 0x02, 0x00, 0x00, 0x00]`). |
| Other | Unknown CID | Dropped silently; returns `(0, 0)`. |

Linux BlueZ centrals often send Connection Parameter Update (`0x12`) or LE Credit Based Connection Requests (`0x14`) on `CID 0x0005`. Returning Command Reject (`[0x01, id, 0x02, 0x00, 0x00, 0x00]`) with matching request identifier `id = rx_buf[1]` prevents those centrals from stalling.

## Attribute database internals and UUID layout

`GattServer` exposes `12` static attributes spanning handles `0x0001..=0x000c` (`HANDLE_MAX = 0x000c`). See [[guides/ble#gatt-attribute-table|GATT attribute table]] for the user-facing handle and property summary; the table below documents the internal Rust constants, `AttrUuid` types, service group boundaries, and declaration encodings read by `read_attr_value()` and `attr_type()`.

| Handle constant | Hex | `attr_type()` | `service_group_end()` | `read_attr_value()` wire bytes |
| --- | --- | --- | --- | --- |
| `HANDLE_GAP_SVC` | `0x0001` | `U16(0x2800)` | `0x0005` (`HANDLE_GAP_APP_VAL`) | `0x1800` (2 B little-endian). |
| `HANDLE_GAP_NAME_DECL` | `0x0002` | `U16(0x2803)` | `None` | `[0x02, 0x03, 0x00, 0x00, 0x2a]` (Read, val `0x0003`, UUID `0x2a00`). |
| `HANDLE_GAP_NAME_VAL` | `0x0003` | `U16(0x2a00)` | `None` | `device_name[..device_name_len]` (default `OpenMAC-BLE`, max `22` B). |
| `HANDLE_GAP_APP_DECL` | `0x0004` | `U16(0x2803)` | `None` | `[0x02, 0x05, 0x00, 0x01, 0x2a]` (Read, val `0x0005`, UUID `0x2a01`). |
| `HANDLE_GAP_APP_VAL` | `0x0005` | `U16(0x2a01)` | `None` | `[0x00, 0x00]` (Generic Unknown appearance). |
| `HANDLE_GATT_SVC` | `0x0006` | `U16(0x2800)` | `0x0006` (`HANDLE_GATT_SVC`) | `0x1801` (2 B little-endian). |
| `HANDLE_OPENMAC_SVC` | `0x0007` | `U16(0x2800)` | `0x000c` (`HANDLE_CTL_VAL`) | `OPENMAC_SVC_UUID` (16 B). |
| `HANDLE_TEL_DECL` | `0x0008` | `U16(0x2803)` | `None` | `[0x12, 0x09, 0x00, OPENMAC_TEL_UUID..]` (Read \| Notify, `19` B). |
| `HANDLE_TEL_VAL` | `0x0009` | `U128(OPENMAC_TEL_UUID)` | `None` | `telemetry[..telemetry_len]` (default `OpenMAC-S3 rust-ble`, max `20` B). |
| `HANDLE_TEL_CCCD` | `0x000a` | `U16(0x2902)` | `None` | `cccd_tel.to_le_bytes()` (`2` B; `0x0000` on connect). |
| `HANDLE_CTL_DECL` | `0x000b` | `U16(0x2803)` | `None` | `[0x0e, 0x0c, 0x00, OPENMAC_CTL_UUID..]` (Read \| WriteNoRsp \| Write, `19` B). |
| `HANDLE_CTL_VAL` | `0x000c` | `U128(OPENMAC_CTL_UUID)` | `None` | `control[..control_len]` (default `ready`, max `20` B). |

### `GattServer` backing state and defaults

`GattServer` holds all mutable database values and L2CAP reassembly state in a fixed-size `#[no_std]` struct (`const fn new()`):

| Field | Type | Default value | Capacity / reset behaviour |
| --- | --- | --- | --- |
| `device_name` | `[u8; 22]` | `b"OpenMAC-BLE"` | Updated via `set_device_name` on `openmac_ble_gatt_start`; preserved across disconnects. |
| `device_name_len` | `usize` | `11` | Clamped to `22` bytes (`HANDLE_GAP_NAME_VAL`). |
| `telemetry` | `[u8; 20]` | `b"OpenMAC-S3 rust-ble"` | Updated via `set_telemetry` on `openmac_ble_gatt_notify`; preserved across disconnects. |
| `telemetry_len` | `usize` | `19` | Clamped to `20` bytes (`ATT_MTU - 3`). |
| `control` | `[u8; 20]` | `b"ready"` | Updated via `ATT_WRITE_REQ` or `ATT_WRITE_CMD` on `HANDLE_CTL_VAL`. |
| `control_len` | `usize` | `5` | Clamped to `20` bytes; excess writes return `ATT_ERR_INVALID_ATTR_VAL_LEN`. |
| `cccd_tel` | `u16` | `0x0000` | Cleared to `0` by `reset_connection()`; only bit `0` (`0x0001` Notify) permitted. |
| `rx_buf` | `[u8; 64]` | zeroed | Multi-fragment L2CAP ACL RX reassembly buffer. |
| `rx_len`, `rx_expected`, `rx_cid` | `usize`, `usize`, `u16` | `0` | Cleared upon PDU completion, invalid Start header, or `reset_connection()`. |

All three custom 128-bit UUIDs are stored in little-endian wire order (ASCII `OPENMAC\0` in the upper bytes):

- `OPENMAC_SVC_UUID`: `4f50454e-4d41-4300-0001-000000000001` (`[0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x43, 0x41, 0x4d, 0x4e, 0x45, 0x50, 0x4f]`).
- `OPENMAC_TEL_UUID`: `4f50454e-4d41-4300-0002-000000000001` (differs at byte `6` = `0x02`).
- `OPENMAC_CTL_UUID`: `4f50454e-4d41-4300-0003-000000000001` (differs at byte `6` = `0x03`).

### Single-PDU L2CAP/ATT size budget across all 12 handles

| Handle | `read_attr_value` length (B) | `ATT_READ_RSP` PDU (`1 + len`) | L2CAP ACL PDU (`4 + ATT`) | Margin under `27`-byte 1M PDU |
| --- | --- | --- | --- | --- |
| `0x0001` (`GAP_SVC`) | `2` | `3` | `7` | `20` B |
| `0x0002` (`GAP_NAME_DECL`) | `5` | `6` | `10` | `17` B |
| `0x0003` (`GAP_NAME_VAL`) | `1..=22` (`11` default) | `2..=23` | `6..=27` | `0..=21` B |
| `0x0004` (`GAP_APP_DECL`) | `5` | `6` | `10` | `17` B |
| `0x0005` (`GAP_APP_VAL`) | `2` | `3` | `7` | `20` B |
| `0x0006` (`GATT_SVC`) | `2` | `3` | `7` | `20` B |
| `0x0007` (`OPENMAC_SVC`) | `16` | `17` | `21` | `6` B |
| `0x0008` (`TEL_DECL`) | `19` | `20` | `24` | `3` B |
| `0x0009` (`TEL_VAL`) | `0..=20` (`19` default) | `1..=21` | `5..=25` | `2..=22` B |
| `0x000a` (`TEL_CCCD`) | `2` | `3` | `7` | `20` B |
| `0x000b` (`CTL_DECL`) | `19` | `20` | `24` | `3` B |
| `0x000c` (`CTL_VAL`) | `0..=20` (`5` default) | `1..=21` | `5..=25` | `2..=22` B |

## ATT PDU state machine and error semantics

`handle_att_pdu` processes every ATT request opcode used during BlueZ, Android, iOS, and nRF Connect discovery and read/write loops, returning `(rsp_len, ntf_len)` in `out_l2cap` and `out_ntf`.

| Opcode | Constant | Minimum PDU len | Behaviour and response constraints |
| --- | --- | --- | --- |
| `0x02` | `ATT_EXCHANGE_MTU_REQ` | `3` | Responds with `ATT_EXCHANGE_MTU_RSP` (`0x03`) advertising fixed server `ATT_MTU = 23` (`[0x03, 0x17, 0x00]`). |
| `0x04` | `ATT_FIND_INFO_REQ` | `5` | Scans `[start..=end]`; groups contiguous 16-bit UUIDs under format `0x01` (`4` B/entry) or 128-bit UUIDs under `0x02` (`18` B/entry), stopping before format mismatch or `ATT_MTU` overflow. |
| `0x06` | `ATT_FIND_BY_TYPE_VALUE_REQ` | `7` | Matches attributes with 16-bit `attr_type == target_type` and exact value slice; emits `(handle, service_group_end)` pairs (`4` B each) for `ATT_FIND_BY_TYPE_VALUE_RSP` (`0x07`). |
| `0x08` | `ATT_READ_BY_TYPE_REQ` | `7` | Matches `AttrUuid::matches_slice(uuid_raw)`; packs uniform-length `(handle, value[..min(vlen, ATT_MTU - 4)])` entries into `ATT_READ_BY_TYPE_RSP` (`0x09`). |
| `0x0a` | `ATT_READ_REQ` | `3` | Reads full value (`<= 22` B) into `ATT_READ_RSP` (`0x0b`), or returns `ATT_ERR_INVALID_HANDLE`. |
| `0x0c` | `ATT_READ_BLOB_REQ` | `5` | Reads from `offset` (`pdu[3..5]`) into `ATT_READ_BLOB_RSP` (`0x0d`); returns `ATT_ERR_INVALID_OFFSET` when `offset > vlen` and empty payload when `offset == vlen`. |
| `0x10` | `ATT_READ_BY_GROUP_TYPE_REQ` | `7` | Validates 16-bit grouping UUID (`0x2800` Primary Service supported, `0x2801` Secondary Service returns `ATT_ERR_ATTRIBUTE_NOT_FOUND`, all other 16-bit or 128-bit UUIDs return `ATT_ERR_UNSUPPORTED_GROUP_TYPE`). |
| `0x12` | `ATT_WRITE_REQ` | `3` | Validates handle and value; replies with `ATT_WRITE_RSP` (`0x13`) or `ATT_ERROR_RSP` (`0x01`). |
| `0x52` | `ATT_WRITE_CMD` | `3` | Executes the same write logic on `HANDLE_TEL_CCCD` and `HANDLE_CTL_VAL` with `rsp_len = 0` (no ATT response or error PDU emitted). |
| Other | Unsupported opcode | `1` | Returns `ATT_ERROR_RSP` with `ATT_ERR_REQUEST_NOT_SUPPORTED` (`0x06`). |

### Discovery packing bounds, edge cases, and BlueZ wire trace

Because `ATT_MTU` is `23` bytes, multi-attribute responses enforce strict uniform-entry packing rules so every reply fits inside one 27-byte Data Channel PDU:

- `ATT_READ_BY_GROUP_TYPE_RSP` (`0x11`) reserves `2` header bytes (`[op, entry_len]`), leaving `21` bytes. The 16-bit services (`HANDLE_GAP_SVC` and `HANDLE_GATT_SVC`) produce `elen = 6` (`2 + 2 + 2`), so pass 1 (`0x0001..0xffff`) packs both into `14` ATT bytes (`18` L2CAP bytes) and breaks before `HANDLE_OPENMAC_SVC` (`elen = 20`). Pass 2 (`0x0007..0xffff`) returns the single 128-bit OpenMAC service (`2 + 20 = 22` ATT bytes, `26` L2CAP bytes). Pass 3 (`0x000d..0xffff`) returns `ATT_ERR_ATTRIBUTE_NOT_FOUND`.
- `ATT_READ_BY_TYPE_RSP` (`0x09`) reserves `2` header bytes and caps each attribute value at `ATT_MTU - 4 = 19` bytes (`21` bytes per entry). When discovering characteristics (`0x2803`) inside `[0x0007..0x000c]`, `HANDLE_TEL_DECL` (`19`-byte value -> `21`-byte entry) fills `23` ATT bytes (`27` L2CAP bytes) so the client discovers `HANDLE_CTL_DECL` on the follow-up pass starting at `0x0009`.
- `ATT_FIND_INFO_RSP` (`0x05`) locks format `0x01` (16-bit UUID) or `0x02` (128-bit UUID) on the first matched handle inside `[start..=end]`. If the scan crosses from a 16-bit attribute into a 128-bit attribute (or the reverse), `handle_att_pdu` breaks out of the loop and returns what fit so far without mixing UUID widths.
- `ATT_READ_BLOB_REQ` (`0x0c`) allows clients to read values starting at `offset` (`0..=vlen`). Passing `offset == vlen` returns a 1-byte `ATT_READ_BLOB_RSP` (`[0x0d]`) signalling end of attribute, while `offset > vlen` returns `ATT_ERR_INVALID_OFFSET` (`0x07`).

| `ATT_READ_BLOB_REQ` offset (`vlen = 19`) | Response opcode | Returned payload |
| --- | --- | --- |
| `0` | `ATT_READ_BLOB_RSP` (`0x0d`) | Full `19` bytes (`<= ATT_MTU - 1 = 22`). |
| `5` | `ATT_READ_BLOB_RSP` (`0x0d`) | `14` bytes (`val[5..19]`). |
| `19` (`offset == vlen`) | `ATT_READ_BLOB_RSP` (`0x0d`) | `0` value bytes (`[0x0d]`). |
| `20` (`offset > vlen`) | `ATT_ERROR_RSP` (`0x01`) | `ATT_ERR_INVALID_OFFSET` (`0x07`). |
- `ATT_WRITE_CMD` (`0x52`, Write Without Response) updates `HANDLE_TEL_CCCD` or `HANDLE_CTL_VAL` identically to `ATT_WRITE_REQ`, including triggering an `"ack:<data>"` notification if subscribed, but always suppresses `ATT_WRITE_RSP` and `ATT_ERROR_RSP` (`rsp_len = 0`).

Verified BlueZ discovery sequence from `gatt_server_full_bluez_discovery_and_rw_notify` in `rust/openmac-ble/tests/ble_hw.rs`:

| Step | Client ATT request (inside `CID 0x0004`) | Server ATT response / notification |
| --- | --- | --- |
| 1 | `ATT_EXCHANGE_MTU_REQ` (`0x02`, client MTU `512`) | `ATT_EXCHANGE_MTU_RSP` (`0x03`, `ATT_MTU = 23`), `rlen = 7`. |
| 2 | `ATT_READ_BY_GROUP_TYPE_REQ` (`0x0001..0xffff`, `0x2800`) | `ATT_READ_BY_GROUP_TYPE_RSP` (`elen = 6`, GAP + GATT), `rlen = 18`. |
| 3 | `ATT_READ_BY_GROUP_TYPE_REQ` (`0x0007..0xffff`, `0x2800`) | `ATT_READ_BY_GROUP_TYPE_RSP` (`elen = 20`, `OPENMAC_SVC_UUID`), `rlen = 26`. |
| 4 | `ATT_READ_BY_GROUP_TYPE_REQ` (`0x000d..0xffff`, `0x2800`) | `ATT_ERROR_RSP` (`ATT_ERR_ATTRIBUTE_NOT_FOUND = 0x0a`). |
| 5 | `ATT_READ_BY_TYPE_REQ` (`0x0007..0x000c`, `0x2803`) | `ATT_READ_BY_TYPE_RSP` (`elen = 21`, `HANDLE_TEL_DECL`), `rlen = 27`. |
| 6 | `ATT_FIND_INFO_REQ` (`0x000a..0x000a`) | `ATT_FIND_INFO_RSP` (fmt `0x01`, `0x000a -> 0x2902`). |
| 7 | `ATT_READ_REQ` on `0x0003` and `0x0009` | `ATT_READ_RSP` returning `"OpenMAC-BLE"` and `"OpenMAC-S3 rust-ble"`. |
| 8 | `ATT_WRITE_REQ` on `0x000a` (`[0x01, 0x00]`) | `ATT_WRITE_RSP` (`0x13`); `notify_enabled()` becomes `true`. |
| 9 | `ATT_WRITE_REQ` on `0x000c` (`"ping"`) | `ATT_WRITE_RSP` (`0x13`) + `ATT_HANDLE_VALUE_NTF` (`0x1b`, handle `0x0009`, `"ack:ping"`). |
| 10 | `ATT_FIND_BY_TYPE_VALUE_REQ` (`0x0001..0xffff`, `0x2800`, `OPENMAC_SVC_UUID`) | `ATT_FIND_BY_TYPE_VALUE_RSP` (`[0x0007, 0x000c]`), `rlen = 9`. |

### Write validation and ATT error codes

Write handlers enforce strict Core Specification checks verified in `rust/openmac-ble/tests/ble_hw.rs`:

- Writing `HANDLE_TEL_CCCD` (`0x000a`) requires `data.len() == 2` (else `ATT_ERR_INVALID_ATTR_VAL_LEN = 0x0d`) and rejects any bit outside `0x0001` (`(val & !0x0001) != 0`, including Indicate bit `0x0002`, with `ATT_ERR_REQUEST_NOT_SUPPORTED = 0x06`).
- Writing `HANDLE_CTL_VAL` (`0x000c`) rejects payloads longer than `20` bytes with `ATT_ERR_INVALID_ATTR_VAL_LEN`. When valid and `self.notify_enabled()` is `true`, `GattServer` copies up to `16` bytes after `"ack:"` into an `ATT_HANDLE_VALUE_NTF` (`0x1b`) frame on `HANDLE_TEL_VAL` (`0x0009`) inside `out_ntf`. If the central writes `20` bytes to `HANDLE_CTL_VAL`, `control` stores all `20` bytes for subsequent reads, while the echo notification truncates after `"ack:"` plus the first `16` bytes (`20` bytes total) so the notification fits inside `ATT_MTU = 23`.
- Writing any other valid handle (`0x0001..=0x0009`, `0x000b`) returns `ATT_ERR_WRITE_NOT_PERMITTED` (`0x03`); handles `0` or `> 0x000c` return `ATT_ERR_INVALID_HANDLE` (`0x01`).

| ATT error constant | Code | Trigger condition in `GattServer` |
| --- | --- | --- |
| `ATT_ERR_INVALID_HANDLE` | `0x01` | `start == 0`, `start > end`, or `handle == 0` / `> HANDLE_MAX` / unknown handle. |
| `ATT_ERR_WRITE_NOT_PERMITTED` | `0x03` | `ATT_WRITE_REQ` targeting a read-only handle (`0x0001..=0x0009`, `0x000b`). |
| `ATT_ERR_INVALID_PDU` | `0x04` | Malformed request shorter than opcode minimum length or invalid UUID length in `0x10`. |
| `ATT_ERR_REQUEST_NOT_SUPPORTED` | `0x06` | Unsupported ATT opcode, or CCCD write setting Indicate (`0x0002`) / reserved bits. |
| `ATT_ERR_INVALID_OFFSET` | `0x07` | `ATT_READ_BLOB_REQ` with `offset > vlen`. |
| `ATT_ERR_ATTRIBUTE_NOT_FOUND` | `0x0a` | Discovery range yielded zero matching attributes, or `0x2801` Secondary Service query. |
| `ATT_ERR_INVALID_ATTR_VAL_LEN` | `0x0d` | CCCD write with `len != 2`, or Control write with `len > 20`. |
| `ATT_ERR_UNSUPPORTED_GROUP_TYPE` | `0x10` | `ATT_READ_BY_GROUP_TYPE_REQ` with non-grouping UUID (such as `0x2803`) or 128-bit UUID. |

`gatt_cccd_handle_length_and_group_type_errors` in `rust/openmac-ble/tests/ble_hw.rs` verifies each negative boundary directly:

| Test input | Expected ATT / API result | State preserved |
| --- | --- | --- |
| Write `1` byte (`[0x01]`) or `3` bytes (`[0x01, 0x00, 0x00]`) to `0x000a` | `ATT_ERR_INVALID_ATTR_VAL_LEN` (`0x0d`) | `notify_enabled()` stays `false`. |
| Write `0x0002` (Indicate bit) to `0x000a` | `ATT_ERR_REQUEST_NOT_SUPPORTED` (`0x06`) | `notify_enabled()` stays `false`. |
| Write `21` bytes to `0x000c` (`HANDLE_CTL_VAL`) | `ATT_ERR_INVALID_ATTR_VAL_LEN` (`0x0d`) | `control_value()` stays `"ready"`. |
| Write to handle `0x0000` or `0x000d` (`HANDLE_MAX + 1`) | `ATT_ERR_INVALID_HANDLE` (`0x01`) | Database untouched. |
| `ATT_READ_BY_GROUP_TYPE_REQ` with `0x2803` (Characteristic Decl) | `ATT_ERR_UNSUPPORTED_GROUP_TYPE` (`0x10`) | Distinct from `0x2801` (`0x0a`). |
| `ATT_READ_BY_GROUP_TYPE_REQ` with `0x2801` (Secondary Service) | `ATT_ERR_ATTRIBUTE_NOT_FOUND` (`0x0a`) | Valid grouping UUID, zero secondary services. |
| `openmac_ble_gatt_notify("hello")` while disconnected | Returns `-1` | Telemetry backing buffer updated to `"hello"`. |

## Notification pipeline and concurrency

`GattServer` sits inside the global static `S_GATT`, protected by `S_GATT_LOCK` (`openmac_idf_sys::rtos::Spinlock`). Both Core 0 (`on_data_rx` -> `gatt_handle_acl_rx`) and Core 1 (`openmac_ble_gatt_notify` or `start_adv_common`) enter `S_GATT_LOCK` only around non-blocking in-memory copies.

```rust title="Notification enqueue and wakeup sequence (rust/openmac-ble/src/gatt.rs)"
// 1. Acquire S_GATT_LOCK: update telemetry (max 20 B), read notify_enabled(), build L2CAP ntf frame.
// 2. Release S_GATT_LOCK.
// 3. Check is_connected() -> else return -1.
// 4. Check enabled && ntf_len > 0 -> else return -2.
// 5. Enqueue via conn_enqueue_notify (TxPrio::Notification, capped at 12 slots) -> else return -3.
// 6. Increment S_GATT_TX and call ble_notify_sched_task() -> return 0.
```

Because `set_telemetry(bytes)` updates the characteristic backing array before checking `is_connected()` and `notify_enabled()`, a central performing a later `ATT_READ_REQ` on `HANDLE_TEL_VAL` (`0x0009`) reads the latest value even when notifications were not subscribed at notification time. `openmac_ble_gatt_notify` truncates C strings at `20` bytes (`ATT_MTU - 3`) and defaults to `b"ping"` when `text` is null.

Internally, `build_notification(handle, data, out_l2cap)` truncates `data` to `ATT_MTU - 3` (`20` bytes), prepends `[ATT_HANDLE_VALUE_NTF (0x1b), handle_lo, handle_hi]`, and wraps the `3 + n` ATT bytes inside a `4`-byte L2CAP header (`[att_len_lo, att_len_hi, 0x04, 0x00]`) via `wrap_l2cap`. Error responses use `write_error(req_op, handle, code, out_l2cap)` to emit `[ATT_ERROR_RSP (0x01), req_op, handle_lo, handle_hi, code]` (`5` ATT bytes, `9` L2CAP bytes).

### ATT PDU and L2CAP frame sizes

| PDU helper | ATT header (B) | Max payload (B) | L2CAP header (B) | Total `TxPdu` bytes (`<= 27`) |
| --- | --- | --- | --- | --- |
| `write_error` (`ATT_ERROR_RSP`) | `5` (`op, req, handle, code`) | `0` | `4` (`CID 0x0004`) | `9` |
| `build_notification` (`ATT_HANDLE_VALUE_NTF`) | `3` (`0x1b, handle`) | `20` | `4` (`CID 0x0004`) | `7..=27` |
| `wrap_l2cap_cid(0x0005, &rej)` | `6` (`0x01, id, 0x0002, 0x0000`) | `0` | `4` (`CID 0x0005`) | `10` |
| `ATT_READ_RSP` / `ATT_READ_BLOB_RSP` | `1` (`0x0b` / `0x0d`) | `22` | `4` (`CID 0x0004`) | `5..=27` |
| `ATT_WRITE_RSP` / `ATT_EXCHANGE_MTU_RSP` | `1` (`0x13`) / `3` (`0x03, 23`) | `0` | `4` (`CID 0x0004`) | `5` / `7` |

| `openmac_ble_gatt_notify` return | Meaning |
| --- | --- |
| `0` | Telemetry updated, `0x1b` notification queued in `TxQueue`, and Core 0 woken. |
| `-1` | No active peripheral connection (`!is_connected()`). |
| `-2` | Connected, but central has not enabled Notify (`0x0001`) on `HANDLE_TEL_CCCD` (`0x000a`). |
| `-3` | `TxQueue` notification lane full (`count >= TXQ_NORMAL_LIMIT = 12`); `conn_tx_drops` incremented. |

When a link tears down (`teardown_connection()` on local `ble gatt off`, peer `LL_TERMINATE_IND`, supervision timeout, or `ble_recover_fsm()`), `gatt_reset_connection()` clears `cccd_tel = 0`, `rx_len = 0`, `rx_expected = 0`, and `rx_cid = 0` so a new central never inherits a stale CCCD subscription or partial L2CAP packet.

## Public C-ABI surface and app integration

`openmac-ble` exports `11` `#[no_mangle] pub extern "C"` symbols consumed by `rust/openmac-app/src/main_app.rs` (for `ble` CLI subcommands) and `rust/openmac-app/src/ota_server.rs` (for HTTP telemetry and `/ble/scan` JSON output). All string pointers (`name`, `text`) are copied immediately into static buffers before the C-ABI call returns, so callers can pass stack-allocated or temporary C strings safely.

| Function signature | Core safety and behaviour | Return value |
| --- | --- | --- |
| `openmac_ble_init() -> i32` | Idempotent `ble_hw_init()`. Allocates EM DMA pools, configures EMI MMU, `btbb`, PTI, and `rwble_isr`. | `0` ok; `-1..-5` or ESP-IDF error code. |
| `openmac_ble_adv_start(name: *const c_char) -> i32` | Calls `ble_hw_init()`, stages non-connectable `ADV_NONCONN_IND` payload (`"OpenMAC-BLE"` if null/empty, max `64` B read before `26` B AD cap), starts Core 0 task. | `0` ok; `-1` on non-S3 or task failure; init error code on hw fail. |
| `openmac_ble_adv_stop()` | Clears `S_ADV_ACTIVE` and `S_ADV_CONNECTABLE` and wakes Core 0. Leaves an existing connection active. | `()` |
| `openmac_ble_gatt_start(name: *const c_char) -> i32` | Calls `ble_hw_init()`, updates GAP `Device Name` (`<= 22` B), stages connectable `ADV_IND` + `SCAN_RSP`, starts Core 0 task. | `0` ok; `-1` on non-S3 or task failure; init error code on hw fail. |
| `openmac_ble_gatt_stop()` | Clears `S_ADV_ACTIVE` and `S_ADV_CONNECTABLE`, calls `conn_request_disconnect()` (`LL_TERMINATE_IND` `0x13`), and wakes Core 0. | `()` |
| `openmac_ble_gatt_notify(text: *const c_char) -> i32` | Updates Telemetry (`<= 20` B, `"ping"` if null) and enqueues `0x1b` notification if connected and subscribed. | `0` ok; `-1` disconnected; `-2` CCCD disabled; `-3` queue full. |
| `openmac_ble_scan_start() -> i32` | Calls `ble_hw_init()`, clears `ScanTable`, resets `S_SCAN_PKTS`, stages `CS[1]` reconfig, starts Core 0 task, sets `S_SCAN_ACTIVE`. | `0` ok; `-1` on non-S3 or task failure; init error code on hw fail. |
| `openmac_ble_scan_stop()` | Clears `S_SCAN_ACTIVE` and wakes Core 0. Existing `ScanTable` entries remain readable until next `scan_start`. | `()` |
| `openmac_ble_scan_snapshot(out: *mut BleScanEntry, max: usize) -> usize` | Null/zero-safe copy of up to `max` `BleScanEntry` records from `S_SCAN_TABLE` under `S_SCAN_LOCK`. | Number of entries copied (`0..=min(max, 16)`). |
| `openmac_ble_get_status(out: *mut OpenmacBleStatus)` | Copies `ble_hw_status()` into `*out` if `out` is non-null. | `()` |
| `openmac_ble_set_tx_power(level_idx: u8) -> u8` | Clamps `level_idx` against `15` and `CONFIG_ESP_PHY_MAX_TX_POWER`, stores `S_TX_POWER_IDX`, sets `S_TX_POWER_DIRTY`, wakes Core 0. | Clamped power index (`0..=15`). |

In `rust/openmac-app/src/main_app.rs`, `cli_handle_ble` maps every `ble` console subcommand directly to these functions (see [[guides/ble#cli-commands|BLE CLI commands]] and [[reference/cli-commands|CLI commands]] for usage syntax).

In `rust/openmac-app/src/ota_server.rs`, two HTTP handlers read `openmac-ble` state on Core 1 without blocking Core 0 scheduling:

- `handle_get_status` queries `openmac_ble_get_status(&mut ble_st)` and writes `22` BLE fields (`ble_inited`, `ble_ver`, `ble_mac`, `ble_adv`, `ble_scan`, `ble_conn`, `ble_conn_cnt`, `ble_conn_evt`, `ble_conn_rx`, `ble_conn_tx`, `ble_gatt_rx`, `ble_gatt_tx`, `ble_events`, `ble_scan_pkts`, `ble_scan_devs`, `ble_tx_irq`, `ble_rx_irq`, `ble_end_irq`, `ble_skip_irq`, `ble_err_irq`, `ble_err_stat`, and `ble_fsm_err`) into a `1024`-byte stack JSON response buffer.
- `handle_get_ble_scan` allocates a `2048`-byte heap response buffer, captures up to `16` entries via `openmac_ble_scan_snapshot`, clamps `name_len` to `MAX_SCAN_NAME_LEN` (`28`), escapes `"` and `\` into a `57`-byte stack buffer (`MAX_SCAN_NAME_LEN * 2 + 1`), drops non-printable bytes outside `0x20..=0x7e`, and returns HTTP `200 OK` JSON (or `500` if buffer allocation fails).

Both `OpenmacBleStatus` and `BleScanEntry` derive `#[repr(C)]`, `Clone`, `Copy`, and `Default`. `OpenmacBleStatus::default()` zeroes all booleans, counters, and `bd_addr`, whereas `BleScanEntry::default()` sets `rssi = -127` so unpopulated slots never masquerade as `0 dBm` close-range peers if an FFI caller inspects array elements beyond the returned count.

:::see-also
- [[ble/overview|BLE 5.0 controller overview]]
- [[ble/connections-and-llcp|Connections, timing, and LLCP]]
- [[guides/ble|BLE controller and GATT server]]
- [[reference/cli-commands|CLI commands]]
:::
