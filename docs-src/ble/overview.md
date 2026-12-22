---
title: BLE 5.0 controller overview
summary: Architecture, bring-up state machine, baseband integration, cross-core scheduling, interrupt recovery, TX power clamping, and host tests for openmac-ble.
section: ble
order: 10
icon: bolt
audience: developers
status: stable
---

`openmac-ble` implements a pure-Rust RivieraWaves RW-BLE 5.0 Link Layer controller, passive legacy scanner, peripheral connection engine, and GATT server for ESP32-S3 without `libbtbb.a` or `libbtdm_app.a`.

## Scope and zero-blob architecture

The crate compiles as `#![no_std]` on bare-metal Xtensa targets (`#![cfg_attr(all(not(test), any(target_arch = "xtensa", target_os = "none")), no_std)]` in `rust/openmac-ble/src/lib.rs`) and exposes `std`-compatible host unit tests on Linux. Its manifest (`rust/openmac-ble/Cargo.toml`) links only `openmac-idf-sys` on all targets plus `openmac-phy` on `xtensa-esp32s3-none-elf`.

Seven submodules separate hardware registers, DMA memory, baseband scheduling, and higher protocol layers:

- `regs`: RW-BLE 5.0 MMIO register addresses (`RWBLE_BASE = 0x6003_1000`), bit masks, 56-slot EMI MMU encoding, and `rf_rw_v9_le_init()`.
- `em`: Exchange Memory offsets, `EtEntry`, `ControlStruct`, `TxDesc`, `RxDesc`, `EmPools`, and `em_init_hardware()`.
- `hw`: `ble_hw_init()`, `ble_recover_fsm()`, `rwble_isr`, hardware clock sampling, TX power clamping, and `OpenmacBleStatus`.
- `adv`: Legacy 1M advertising (`ADV_NONCONN_IND`, `ADV_IND`, `SCAN_RSP`), `advDelay` PRNG, Core 1 staging, and the unified `ble_sched_task`.
- `scan`: Passive legacy 1M scanning on `CS[1]` and the 16-entry `BleScanEntry` table.
- `conn`: Peripheral `CONNECT_IND` parser, anchor timing, CSA#1 hopping, `TxQueue`, LLCP state machine, and unified `RXDESC` draining.
- `gatt`: `#![no_std]` L2CAP (`CID 0x0004` and `0x0005`), fixed 23-byte `ATT_MTU` server, attribute database, and C-ABI notification API.

Hardware initialisation checks both `openmac_idf_sys::IS_ESP32S3` and `openmac_idf_sys::sdkconfig::CONFIG_OPENMAC_BLE_ENABLE`. Three target profiles compile from the same codebase:

| Build profile | Target cfg flags | Hardware registers and DMA | C-ABI entry-point behaviour |
| --- | --- | --- | --- |
| ESP32-S3 firmware | `xtensa`, `openmac_target_esp32s3` | Full RW-BLE MMIO, EMI MMU, IRAM ISR, Core 0 `openmac_ble` task. | Runs full Link Layer and GATT controller when `CONFIG_OPENMAC_BLE_ENABLE` is true. |
| Legacy ESP32 firmware | `xtensa`, `!openmac_target_esp32s3` | Hardware blocks excluded by `cfg`; zero DMA allocated. | `openmac_ble_init`, `adv_start`, `gatt_start`, and `scan_start` return `-1`; `gatt_notify` returns `-1` (`!is_connected()`). |
| Linux host test | `not(any(target_arch = "xtensa", target_os = "none"))` | Pure-Rust packet, timing, queue, and GATT logic compiled with `std` test harness. | Hardware bring-up entry points return `-1`; `_keep_atomics_referenced` prevents dead-code warnings on shared atomics. |

Because `EmPools::empty()` starts with null pointers and `ble_hw_init()` runs lazily on first use, firmware builds that never invoke `ble init`, `ble adv on`, `ble scan on`, or `ble gatt on` allocate zero bytes of internal DMA DRAM and zero bytes of PSRAM for Bluetooth.

### SDK configuration and interrupt bindings

`openmac-ble` reads compile-time target flags and `sdkconfig` values re-exported from `openmac-idf-sys` (`rust/openmac-idf-sys/src/lib.rs`) without hardcoding ESP-IDF interrupt numbers:

| `openmac-idf-sys` symbol | ESP32-S3 value | Legacy ESP32 / Host value | Role in `openmac-ble` |
| --- | --- | --- | --- |
| `IS_ESP32S3` | `true` | `false` | Gates all RW-BLE MMIO, EMI MMU, and FreeRTOS task creation. |
| `RWBLE_INTR_SOURCE` | `Some(ETS_RWBLE_INTR_SOURCE)` | `None` | Passed to `esp_intr_alloc` with `ESP_INTR_FLAG_IRAM` for `rwble_isr`. |
| `sdkconfig::CONFIG_OPENMAC_BLE_ENABLE` | `true` (default) | Build-configurable | Disables `ble_hw_init()` cleanly (`-1`) when turned off in `sdkconfig`. |
| `sdkconfig::CONFIG_ESP_PHY_MAX_TX_POWER` | Max dBm (`20` default) | Build-configurable | Upper bound enforced by `clamp_ble_tx_power_idx()`. |

Power-domain and baseband bring-up call into `openmac-phy::init` (`esp_wifi_bt_power_domain_on`, reference-counted under `S_WIFI_BT_PD_LOCK` and `S_WIFI_BT_PD_COUNT`, plus `esp_phy_enable(PHY_MODEM_BT)`), ensuring Wi-Fi and BLE share power-domain state cleanly without powering down an active Wi-Fi radio.

## Controller initialisation state machine

`ble_hw_init()` coordinates hardware bring-up through `S_INIT_STATE`, an `AtomicU8` holding one of three states: `INIT_UNINIT` (`0`), `INIT_IN_PROGRESS` (`1`), or `INIT_READY` (`2`). Calling `ble_hw_init()` executes an acquire-release `compare_exchange` from `INIT_UNINIT` to `INIT_IN_PROGRESS` so concurrent callers on Core 0 or Core 1 cannot race DMA allocation or register setup.

| `S_INIT_STATE` value | Name | Transition on `ble_hw_init()` |
| --- | --- | --- |
| `0` | `INIT_UNINIT` | Claimed atomically via `compare_exchange` to `1`; proceeds through the 8-step hardware sequence. |
| `1` | `INIT_IN_PROGRESS` | Returns `-2` immediately without mutating state. |
| `2` | `INIT_READY` | Returns `0` immediately; guarantees idempotent C-ABI calls. |

If any step between step 4 and step 7 fails, `ble_hw_init()` stores `INIT_UNINIT` back into `S_INIT_STATE` with `Ordering::Release` before returning a negative error code.

1. Clamp the default TX power stored in `S_TX_POWER_IDX` against `CONFIG_ESP_PHY_MAX_TX_POWER`.
2. Turn on the shared Wi-Fi/BT power domain (`openmac_phy::init::esp_wifi_bt_power_domain_on()`), enable and reset `PERIPH_BT_MODULE`, and enable the BT PHY modem (`esp_phy_enable(PHY_MODEM_BT)`).
3. Initialise the pure-Rust Bluetooth baseband (`bt_bb_v2_init_cmplx(1)`, `bt_bb_v2_recorrect()`, and `bt_bb_corr_set()` in `openmac-phy::btbb`).
4. Read the 6-byte Bluetooth MAC address via `esp_read_mac(..., ESP_MAC_BT)`; if eFuse BT MAC read fails, read `esp_efuse_mac_get_default` and add `2` to the last octet (`mac[5].wrapping_add(2)`).
5. Issue `rwble_soft_reset()`, which clears `RWBLECNTL_EN_BIT` (`1 << 8`), asserts `RWBLECNTL_MASTER_SOFT_RST_BIT` (`1 << 31`), and polls up to `10_000` cycles for reset completion (`-3` on timeout).
6. Disable and clear interrupts (`INTCNTL0 = 0`, `INTACK0 = 0xffff_ffff`), then verify `VERSION` (`0x6003_1004`) equals `EXPECTED_VERSION_S3` (`0x0900_1b00`, returning `-4` on mismatch).
7. Allocate internal DMA pools and program the 56-slot EMI MMU and 40-byte RF frequency table via `em_init_hardware()` (`-5` on DMA allocation failure, freeing partial pools).
8. Program RW-BLE core registers, calibrated RF turnaround timing, and `coex_pti_v2()` via `program_rwble_core_regs()`, install the IRAM ISR `rwble_isr`, enable interrupts, set `RWBLECNTL_EN_BIT`, and publish `INIT_READY`.

| Return code | Trigger condition | Recovery action |
| --- | --- | --- |
| `0` | Initialisation succeeded or `S_INIT_STATE` was already `INIT_READY`. | None needed; controller is ready. |
| `-1` | Non-ESP32-S3 target or `CONFIG_OPENMAC_BLE_ENABLE` is false. | Build for ESP32-S3 with `CONFIG_OPENMAC_BLE_ENABLE=y`. |
| `-2` | Another thread or core currently holds `INIT_IN_PROGRESS`. | Retry after the first caller finishes. |
| `-3` | `RWBLECNTL_MASTER_SOFT_RST_BIT` did not clear within `10_000` reads. | Verify BT clock and power domain before calling `ble_hw_init()`. |
| `-4` | Hardware `VERSION` register did not read `0x0900_1b00`. | Confirm ESP32-S3 silicon target and peripheral clock gating. |
| `-5` | `alloc_dma_zeroed` failed (`MALLOC_CAP_DMA \| MALLOC_CAP_INTERNAL`) or returned non-DMA address. | Free internal DRAM before running `ble init` or `ble gatt on`. |
| Other negative | `esp_intr_alloc` failed on `ETS_RWBLE_INTR_SOURCE`. | Check available Core 0 interrupt slots. |

## Baseband and coexistence integration

`openmac-ble` delegates radio baseband calibration and hardware coexistence arbiter setup to `rust/openmac-phy/src/btbb.rs` instead of proprietary `libbtbb.a` objects. During bring-up, `bt_bb_v2_init_cmplx(1)` sets frequency-table lock bit `0x0200_0000` on `0x6000_e0c4`, enables the BT baseband TX path (`bt_bb_v2_tx_set(0)`), calibrates RX AGC, correlator, DPO, restart, target, detect, and RSSI thresholds (`bt_bb_v2_rx_set(4)`), sets the filter (`bt_bb_filter_sel()`), updates `0x6000_60fc`, clears `0x6000_e0c4`, and prints `btbb version: openmac-rust-v2`.

Following `bt_bb_v2_init_cmplx(1)`, `ble_hw_init()` runs `bt_bb_v2_recorrect()` and `bt_bb_corr_set()` to apply RX baseband fine-gain and correlator parameters across `0x6001_1000..` and `0x6001_c000..` registers.

The call order between RW-BLE soft reset and coexistence setup is strict. `rwble_soft_reset()` clears RW-BLE internal coexistence enable bits inside `0x6003_1048`, `0x6003_1150`, and `0x6003_1530`. Therefore `ble_hw_init()` and `ble_recover_fsm()` call `openmac_phy::btbb::coex_pti_v2()` inside `program_rwble_core_regs()` after `rwble_soft_reset()` completes rather than during step 3.

`coex_pti_v2()` carries `#[link_section = ".iram1.openmac"]` and configures hardware arbiter registers (`0x6003_5084`, `0x6003_5098`, `0x6003_509c`, `0x6003_1530`, `0x6003_1150`, and `0x6003_1048`) to wire BLE 4-bit Packet Traffic Arbitration ([[term:PTI]]) outputs into the ESP32-S3 coexistence block. `rust/openmac-ble/src/em.rs` assigns distinct 4-bit PTI priorities (`0..=15`) per Exchange Table activity:

| Constant | Value | Activity |
| --- | --- | --- |
| `BLE_PTI_SCAN` | `7` | Passive 1M legacy scanning (`CS[1]`). |
| `BLE_PTI_ADV` | `10` | Non-connectable and connectable advertising (`CS[0]`). |
| `BLE_PTI_CONN` | `14` | Active peripheral connection events (`CS[2]`). |
| `BLE_PTI_MAX` | `15` | Hard upper clamp enforced in `pack_et_entry`. |

Wi-Fi coexistence registers in `openmac-coex` share the same 4-bit PTI scale, allowing Wi-Fi critical management frames (PTI `14`) and BLE connection events (PTI `14`) to arbitrate without starving beacon reception or active links.

### Pure-Rust `openmac-phy::btbb` register chain

`rust/openmac-phy/src/btbb.rs` implements the clean-room replacement for `libbtbb.a` (`bt_bb_v2.o`) and `btbb_init.c`. Calling `bt_bb_v2_init_cmplx(1)` followed by `bt_bb_v2_recorrect()` and `bt_bb_corr_set()` programs the ESP32-S3 Bluetooth baseband blocks:

| Function | Target MMIO blocks | Configured baseband parameters |
| --- | --- | --- |
| `bt_bb_v2_tx_set(0)` | `0x6001_1008..1018` | TX path mode `[22:17]` and modulation delay timing. |
| `bt_bb_v2_rx_set(4)` | `0x6001_1000..18b0`, `0x6001_c000..c1a4`, `0x6002_6010` | Sets mode `4`, calls `corr_set`, `dpo_set`, `restart_set`, `target_set`, `detect_set`, `gain_set`, `rx_rssi_thresh(-100, -110)`, and `recorrect`, and clears `0x6003_3c18` bit `31`. |
| `bt_bb_gain_set()` | `0x6001_1844..185c`, `0x6001_c0a4`, `0x6001_c0d0` | Reads `phy_param[0x2dc..0x2e0]` and hardware AGC registers to program max gain (`bt_agc_gain_max`) and DC offset tables. |
| `bt_bb_filter_sel()` | `0x6001_104c` | Sets bit `4` (`16`) to select the BT baseband RX filter. |
| `bt_bb_v2_recorrect()` | `0x6001_1840..18b0`, `0x6001_c080..c084` | Applies RX IQ and DC recorrection bits. |
| `bt_bb_corr_set()` | `0x6001_1064..1068` | Programs access-address correlator thresholds and sync tolerances. |
| `coex_pti_v2()` | `0x6003_1048..1530`, `0x6003_5084..509c`, `0x6001_c080` | Enables hardware Wi-Fi/BLE coexistence timers and priority routing after RW-BLE reset. |

`openmac-phy::btbb` also exports `esp_btbb_enable()` and `esp_btbb_disable()` guarded by `BTBB_LOCK` and reference counter `BTBB_REF`, ensuring shared callers remain balanced if `CONFIG_BT_ENABLED`, `CONFIG_IEEE802154_ENABLED`, or `CONFIG_OPENMAC_BLE_ENABLE` is active.

## TX power control and regulatory clamping

BLE TX power uses a 4-bit hardware index (`0..=15`) written to `CS[idx].TXRXCNTL` (word `12`, masked with `0x000f`). On ESP32-S3, each step changes RF output by `3` dB following `-24 + 3 * idx` dBm, spanning `-24` dBm at index `0` to `+21` dBm at index `15`.

`BLE_TX_POWER_DEFAULT_IDX` defaults to `9` (`+3` dBm), keeping initial advertising emissions within regional limits while providing reliable link margin. `clamp_ble_tx_power_idx(level_idx, max_phy_dbm)` enforces two bounds at compile time (`const fn`) and runtime:

1. Cap `level_idx` to `BLE_TX_POWER_MAX_IDX` (`15`).
2. Compute `max_from_phy = (max_phy_dbm + 24) / 3` (or `0` when `max_phy_dbm <= -24`, clamped to `15`) against `CONFIG_ESP_PHY_MAX_TX_POWER`.
3. Return the smaller of the two indices.

| TX power index | Output power (dBm) | Clamped under `20 dBm` limit | Notes |
| --- | --- | --- | --- |
| `0` | `-24` | `0` | Minimum output; used when `max_phy_dbm <= -24`. |
| `8` | `0` | `8` | Clamped maximum when `CONFIG_ESP_PHY_MAX_TX_POWER = 0`. |
| `9` | `+3` | `9` | `BLE_TX_POWER_DEFAULT_IDX` boot default. |
| `14` | `+18` | `14` | Highest step at or below a `20 dBm` PHY limit. |
| `15` | `+21` | `14` | `BLE_TX_POWER_MAX_IDX`; allowed only when `max_phy_dbm >= 21`. |

Calling `ble_set_tx_power(level_idx)` or its C-ABI wrapper `openmac_ble_set_tx_power(level_idx)` updates `S_TX_POWER_IDX`, sets `S_TX_POWER_DIRTY` to `true`, and wakes Core 0 via `ble_notify_sched_task()`. Core 0 then writes the new index into `CS[0]` (between advertising events) or `CS[2]` (at the next connection event boundary) so live DMA descriptors never experience mid-flight mutation.

## Memory model and cross-core synchronisation

`openmac-ble` allocates zero PSRAM (`MALLOC_CAP_SPIRAM`) and zero heap blocks during normal packet processing. All static state resides in fixed-size globals and `EmPools` inside internal SRAM, while Core 0 and Core 1 coordinate through atomic flags and short non-blocking `openmac_idf_sys::rtos::Spinlock` critical sections (`portMUX_TYPE` layout `{ owner: 0xB33F_FFFF, count: 0 }`).

| Static state / lock | Module | Protected data and cross-core discipline |
| --- | --- | --- |
| `S_INIT_STATE` (`AtomicU8`) | `hw.rs` | `0 -> 1 -> 2` CAS guard around `ble_hw_init()`. |
| `S_EM_POOLS` (`SyncCell<EmPools>`) | `hw.rs` | `5,572` B total internal DMA DRAM allocated once during `ble_hw_init()`; mutated by Core 0 only after init. |
| `S_BLE_TASK_HANDLE` (`AtomicPtr<c_void>`) | `hw.rs` | FreeRTOS handle for `openmac_ble`, published immediately at `ble_sched_task` entry before any interrupt wakeups. |
| `S_TX_POWER_IDX` / `S_TX_POWER_DIRTY` | `hw.rs` | Clamped TX power staged by Core 1 and flushed to `CS[0]` or `CS[2]` by Core 0. |
| `S_FSM_ERROR_PENDING` (`AtomicBool`) | `hw.rs` | Set by `rwble_isr` on `INT_ERROR`; cleared and recovered by Core 0. |
| `S_TASK_STATE` (`AtomicU8`) | `adv.rs` | `0 -> 1 -> 2` CAS guard preventing duplicate `openmac_ble` task spawns. |
| `S_ADV_CFG_LOCK` + `S_STAGED_ADV` | `adv.rs` | Spinlock-guarded 31-byte AD staging buffer written on Core 1 and consumed by Core 0 between ADV events. |
| `S_SCAN_LOCK` + `S_SCAN_TABLE` | `scan.rs` | Spinlock-guarded 16-entry `BleScanEntry` table updated by Core 0 RX drain and read by Core 1 snapshots. |
| `S_TXQ_LOCK` + `S_TXQ` | `conn.rs` | Spinlock-guarded 16-slot `TxQueue` pushed by GATT/LLCP/API callers and popped by Core 0 `pump_tx`. |
| `S_GATT_LOCK` + `S_GATT` | `gatt.rs` | Spinlock-guarded `GattServer` mutated on Core 0 ACL RX and Core 1 `openmac_ble_gatt_notify` / name updates. |

Internal DMA allocations in `em.rs` use `alloc_dma_zeroed(size)` (`MALLOC_CAP_DMA | MALLOC_CAP_INTERNAL`) and enforce `(addr & 0xfff0_0003) == 0x3fc0_0000`, guaranteeing every Exchange Memory buffer lies inside ESP32-S3 4-byte-aligned internal DMA DRAM (`0x3fc0_0000..0x3fcf_fffc`).

## Cross-core execution and task scheduling

All RW-BLE Exchange Memory writes, `ACTSCHCNTL` triggers, `RXDESC` drains, and `TXDESC` pumps execute exclusively on Core 0 inside `ble_sched_task`, registered under the FreeRTOS name `openmac_ble`. Callers from `openmac_cli` or HTTP handlers in `openmac-app` run on Core 1 and communicate solely through lock-free atomics and spinlock-guarded staging structs.

```text title="Cross-core staging and Core 0 scheduler boundary"
Core 1 (CLI / HTTP / App)                    Core 0 (openmac_ble, prio 23, 3584 B)
-------------------------                    -------------------------------------
openmac_ble_adv_start()                      ble_sched_task()
  -> acquire S_ADV_CFG_LOCK                    -> check S_FSM_ERROR_PENDING
  -> write S_STAGED_ADV                        -> drain RXDESC[0..10] (ble_drain_rx)
  -> S_ADV_RECONFIG_PENDING = true             -> if connected: conn_tick() + wait 5 ms
  -> ensure_ble_task_started()                 -> else if S_ADV_RECONFIG_PENDING:
  -> S_ADV_ACTIVE = true                            reconfigure CS[0] / TXDESC[0..1]
  -> ble_notify_sched_task()  ---(notify)--->  -> schedule ADV / Scan ET via ACTSCHCNTL
                                               -> ulTaskGenericNotifyTake(wait 10 ms)
```

Task creation is guarded by `S_TASK_STATE` (`TASK_STOPPED = 0`, `TASK_STARTING = 1`, `TASK_RUNNING = 2`) in `rust/openmac-ble/src/adv.rs`. `ensure_ble_task_started()` performs a CAS from `TASK_STOPPED` to `TASK_STARTING` before calling `xTaskCreatePinnedToCore(..., 3584, ..., 23, &mut handle, 0)`. If a second caller arrives while the task is starting, it spins on `vTaskDelay(1)` until the handle is published rather than spawning a second scheduler task.

Inside `ble_sched_task`, the first statement calls `xTaskGetCurrentTaskHandle()` and stores it into `S_BLE_TASK_HANDLE` with `Ordering::Release`. That avoids a startup race where `rwble_isr` or a Core 1 notification fires before `xTaskCreatePinnedToCore` writes `handle` back to the caller.

The `3584`-byte internal DRAM stack leaves over `2.5 KiB` of headroom above the compiled call chain (`< 1 KiB`) while preserving internal DMA memory for Wi-Fi TX pools and the SDR dump banks. Wait timeouts adapt automatically to link state: `conn_wait_ticks` uses `5 ms` (`(5 * configTICK_RATE_HZ / 1000).max(1)`) when connected, and `idle_wait_ticks` uses `10 ms` while advertising, scanning, or parked.

When `S_ADV_ACTIVE` and `S_SCAN_ACTIVE` are both `false` and `is_connected()` is `false`, `ble_sched_task` sleeps on `ulTaskGenericNotifyTake` without touching `SLOTCLK` or `ACTSCHCNTL`.

| FreeRTOS / ESP-IDF symbol | Context | Purpose |
| --- | --- | --- |
| `xTaskCreatePinnedToCore` | Core 1 / init caller | Spawns `openmac_ble` (`3584` B stack, priority `23`, core `0`) once via `S_TASK_STATE`. |
| `xTaskGetCurrentTaskHandle` | Core 0 task entry | Publishes `S_BLE_TASK_HANDLE` with `Ordering::Release` before the loop starts. |
| `xTaskGenericNotify` | Task context (`ble_notify_sched_task`) | Increments notification index `0` (`eNotifyAction_eIncrement`) when `S_BLE_TASK_HANDLE` is non-null. |
| `vTaskGenericNotifyGiveFromISR` | IRAM ISR (`rwble_isr`) | Increments notification index `0` on RX, end-of-event, skip, or error interrupts. |
| `_frxt_setup_switch` | IRAM ISR (`rwble_isr`) | Requests an immediate FreeRTOS context switch when `woken != 0`. |
| `ulTaskGenericNotifyTake` | Core 0 loop tail | Clears pending notification count (`xClearCountOnExit = 1`) and sleeps `conn_wait_ticks` or `idle_wait_ticks`. |
| `esp_intr_alloc` | `ble_hw_init()` | Registers `rwble_isr` on `ETS_RWBLE_INTR_SOURCE` with `ESP_INTR_FLAG_IRAM`. |

Using `eNotifyAction_eIncrement` on the sender side and `xClearCountOnExit = 1` on the Core 0 receiver collapses burst wake-ups into one drain pass while never losing a pending wakeup edge between `ble_drain_rx()` and `ulTaskGenericNotifyTake()`.

## Interrupt handling and FSM error recovery

`ble_hw_init()` allocates `ETS_RWBLE_INTR_SOURCE` with `ESP_INTR_FLAG_IRAM` and attaches `rwble_isr`, which is placed in `.iram1.openmac` so SPI flash cache stalls never block BLE event interrupts.

```rust title="IRAM ISR dispatch flow (rust/openmac-ble/src/hw.rs)"
#[link_section = ".iram1.openmac"]
unsafe extern "C" fn rwble_isr(_arg: *mut c_void) {
    let stat = read32(INTSTAT0);
    if stat == 0 {
        return;
    }
    write32(INTACK0, stat);
    // Increment S_TX_IRQ, S_RX_IRQ, S_END_IRQ, S_SKIP_IRQ
    // On INT_ERROR: snapshot ERRORTYPESTAT and FSMERR_REG, set S_FSM_ERROR_PENDING
    // Wake openmac_ble task on INT_RX | INT_ENDEVT | INT_SKIPEVT | INT_ERROR
}
```

Writing `stat` back to `INTACK0` clears only observed interrupts. When `INT_ERROR` fires, the ISR snapshots `ERRORTYPESTAT` (`0x6003_1060`) into `S_LAST_ERR_STAT` and `FSMERR_REG` (`0x6003_12dc`) into `S_LAST_FSM_ERR`, increments `S_ERR_IRQ`, and sets `S_FSM_ERROR_PENDING` to `true`. On any of `INT_RX`, `INT_ENDEVT`, `INT_SKIPEVT`, or `INT_ERROR`, the ISR invokes `vTaskGenericNotifyGiveFromISR` on `S_BLE_TASK_HANDLE` and yields via `_frxt_setup_switch()` if a higher-priority task woke.

At the top of each `ble_sched_task` iteration, Core 0 checks `S_FSM_ERROR_PENDING.swap(false, Ordering::AcqRel)` and recovers the controller without reallocating DMA RAM:

1. Check `fsm_recoveries < MAX_FSM_RECOVERIES` (`8`) so a permanent hardware fault cannot trap Core 0 in an infinite reset loop.
2. Call `conn_force_teardown_on_error()` to drop any active peripheral link, mark `TXDESC[2..3]` `TXDONE = 1`, clear `TxQueue`, and reset `GattServer` CCCD and reassembly state.
3. Call `reset_rx_ring_cursor()` to realign `S_RX_CUR` to descriptor `0`, matching `CURRENTRXDESCPTR = EM_RXDESC_OFFSET` programmed during re-init.
4. Run `ble_recover_fsm()`: mask `INTCNTL0`, ack all interrupts, issue `rwble_soft_reset()`, repopulate `EM_FT`, `ET[0..16]`, `CS[0..12]`, and `RXDESC[0..10]` via `em_reset_rings()`, rerun `program_rwble_core_regs()` (including `coex_pti_v2()`), and re-enable `RWBLECNTL_EN_BIT`.
5. Clear cached `last_adv_et` and `last_scan_et` indices, and re-arm `S_ADV_RECONFIG_PENDING` or `S_SCAN_RECONFIG_PENDING` if advertising or scanning was active.

## Clock sampling and shared RFPLL contention

RW-BLE measures time in 28-bit Bluetooth half-slots (`312.5 us` ticks in `SLOTCLK`, masked by `SLOTCLK_MASK = 0x0fff_ffff`) plus a sub-slot down-counter `FINETIMECNT` (`0..=624` half-microseconds). `ble_try_read_time()` samples the clock safely:

1. Write `SLOTCLK_SAMP_BIT` (`1 << 31`) to `SLOTCLK` (`0x6003_101c`).
2. Poll `SLOTCLK` up to `1000` reads until hardware clears `SLOTCLK_SAMP_BIT`.
3. If the bit fails to clear, increment `S_CLK_TIMEOUTS` and return `None` (`ble_read_time()` falls back to `(0, 0)`).
4. Read `hs = read32(SLOTCLK) & SLOTCLK_MASK` and `fine_raw = (read32(FINETIMECNT) & 0x03ff) as u16`, converting the down-counter to elapsed half-microseconds via `FINETIMECNT_MAX_HUS.saturating_sub(fine_raw)`.

Because ESP32-S3 shares a single `RFPLL` between Wi-Fi, BLE, and the SDR dump engine, active BLE events retune the radio every `50 ms` (`BLE_ADV_INTERVAL_BASE_US = 50_000`) plus `advDelay` (`0..=10 ms`) or at every connection interval. When using off-channel SDR or LTE captures, stop BLE first as documented in [[guides/ble#switch-between-ble-and-sdr-or-lte|Switch between BLE and SDR or LTE]].

## Status telemetry and HTTP / CLI consumers

`ble_hw_status()` and `openmac_ble_get_status()` populate `OpenmacBleStatus` (`#[repr(C)]`) from the controller atomics and `ScanTable` count. Both the serial CLI (`ble status` in `rust/openmac-app/src/main_app.rs`) and the HTTP status endpoint (`rust/openmac-app/src/ota_server.rs`) read this struct.

| Field | Type | Source | Meaning |
| --- | --- | --- | --- |
| `inited` | `bool` | `S_INIT_STATE == 2` | True after `ble_hw_init()` completes all 8 steps. |
| `adv_active` | `bool` | `S_ADV_ACTIVE` | Legacy advertising scheduler enabled. |
| `scan_active` | `bool` | `S_SCAN_ACTIVE` | Passive 1M scanner enabled. |
| `rwble_version` | `u32` | `S_RWBLE_VER` | Hardware `VERSION` register (`0x0900_1b00` on ESP32-S3). |
| `tx_irq` | `u32` | `S_TX_IRQ` | Cumulative `INT_TX` count in `rwble_isr`. |
| `rx_irq` | `u32` | `S_RX_IRQ` | Cumulative `INT_RX` count in `rwble_isr`. |
| `end_irq` | `u32` | `S_END_IRQ` | Cumulative `INT_ENDEVT` count in `rwble_isr`. |
| `skip_irq` | `u32` | `S_SKIP_IRQ` | Cumulative `INT_SKIPEVT` count in `rwble_isr`. |
| `err_irq` | `u32` | `S_ERR_IRQ` | Cumulative `INT_ERROR` count in `rwble_isr`. |
| `last_err_stat` | `u32` | `S_LAST_ERR_STAT` | Last `ERRORTYPESTAT` (`0x6003_1060`) latched on `INT_ERROR`. |
| `last_fsm_err` | `u32` | `S_LAST_FSM_ERR` | Last `FSMERR_REG` (`0x6003_12dc`) latched on `INT_ERROR`. |
| `adv_events` | `u32` | `S_ADV_EVENTS` | Advertising events pushed to `ACTSCHCNTL`. |
| `scan_pkts` | `u32` | `S_SCAN_PKTS` | Valid legacy advertising PDUs parsed in `ingest_scan_rx`. |
| `scan_devs` | `u32` | `scan_device_count()` | Distinct advertisers held in `ScanTable` (`0..=16`). |
| `bd_addr` | `[u8; 6]` | `S_BD_ADDR` | Local MSB-first Bluetooth address from eFuse. |
| `connectable` | `bool` | `S_ADV_CONNECTABLE` | True when `ADV_IND` + `SCAN_RSP` GATT mode is active. |
| `connected` | `bool` | `S_CONNECTED` | Active peripheral connection on `CS[2]`. |
| `conn_count` | `u32` | `S_CONN_COUNT` | Total accepted `CONNECT_IND` connections since boot. |
| `conn_events` | `u32` | `S_CONN_EVENTS` | Connection events scheduled on `CS[2]`. |
| `conn_rx_pkts` | `u32` | `S_CONN_RX_PKTS` | Valid non-duplicate Data/LLCP RX packets accepted. |
| `conn_tx_pkts` | `u32` | `S_CONN_TX_PKTS` | Data/LLCP PDUs written into `TXDESC[2..3]`. |
| `gatt_rx` | `u32` | `S_GATT_RX` | L2CAP ACL PDUs dispatched into `GattServer`. |
| `gatt_tx` | `u32` | `S_GATT_TX` | ATT responses and notifications queued by GATT. |
| `conn_tx_drops` | `u32` | `S_CONN_TX_DROPS` | Enqueue rejections when `TxQueue` hits limit (`12` or `16`). |

In `ota_server.rs`, the JSON status payload serialises `ble_inited`, `ble_ver`, `ble_mac`, `ble_adv`, `ble_scan`, `ble_conn`, `ble_conn_cnt`, `ble_conn_evt`, `ble_conn_rx`, `ble_conn_tx`, `ble_gatt_rx`, `ble_gatt_tx`, `ble_events`, `ble_scan_pkts`, `ble_scan_devs`, `ble_tx_irq`, `ble_rx_irq`, `ble_end_irq`, `ble_skip_irq`, `ble_err_irq`, `ble_err_stat`, and `ble_fsm_err`. The separate `/ble/scan` handler calls `openmac_ble_scan_snapshot` into a `16`-element stack array and JSON-escapes quotes and backslashes inside `BleScanEntry.name` before formatting.

### Diagnostic counter interpretation

| Symptom in `ble status` | Underlying cause | Expected recovery / action |
| --- | --- | --- |
| `err_irq > 0` with `last_err_stat != 0` | RW-BLE hardware or FSM fault (`INT_ERROR`). | Core 0 triggers `ble_recover_fsm()` automatically up to `8` times and restores `CS[0]`/`CS[1]`. |
| `skip_irq` rises rapidly relative to `end_irq` | High-priority Wi-Fi TX/RX or insufficient `450`-hus lead under `ACTSCHCNTL`. | Reduce Wi-Fi burst traffic or inspect `BLE_PTI_*` arbitration; `conn_tick` advances `evt_inc` automatically. |
| `conn_tx_drops > 0` (`conn_tx_drops` field) | Application called `ble notify` faster than `12` queued PDUs drain across connection intervals. | Slow notification rate or wait for central `ATT_HANDLE_VALUE_NTF` drain; LLCP slots `12..15` remain intact. |
| `scan_pkts > 0` while `scan_devs == 16` | `ScanTable` reached `MAX_SCAN_DEVICES = 16` distinct peers. | Existing `16` peers continue updating RSSI/counts; run `ble scan off` and `ble scan on` to clear table. |
| `inited == 0` after `ble gatt on` | `ble_hw_init()` returned `-1` (non-S3) or `-5` (DMA DRAM exhausted). | Check `free_dma` / `largest_dma` printed on serial console and free internal DRAM. |

## Host unit test suite

`rust/openmac-ble/tests/ble_hw.rs` provides `20` deterministic host tests verifying every non-MMIO component and packing rule on Linux without hardware:

| Test function | Verified invariants |
| --- | --- |
| `hardware_descriptor_sizes_match_rwble_v9` | `EtEntry` (`16` B), `ControlStruct` (`90` B), `TxDesc` (`14` B), `RxDesc` (`20` B). |
| `emi_mmu_register_addresses_and_encoding_roundtrip` | `em_base_reg` split at slot `48`, `encode_em_base` / `decode_em_base` round-trip, `0x0400 -> 1 << 26`. |
| `et_cs_and_txdesc_packing` | `cs_em_ptr_words`, `txdesc_em_offset`, `rxdesc_em_offset`, `pack_et_entry`, `ControlStruct` LSB-first `set_bdaddr`. |
| `adv_ad_payload_and_header_encoding` | `build_adv_ad_payload` Flags + Complete (`0x09`) vs Shortened (`0x08`) truncation at `31` B, `pack_adv_txph`. |
| `scan_ad_name_and_legacy_rx_parsing` | `parse_ad_name` precedence and truncation safety, `parse_legacy_adv_rx` `AdvA` reversal, rejection of `0x07`. |
| `connect_ind_parser_and_anchor_math` | `parse_connect_ind` validation, `rx_sync_to_anchor` borrow, `first_conn_anchor`, `offset_anchor_minus_hus`, `csa1_next_unmapped`. |
| `slave_conn_cs_and_data_txph_packing` | `configure_slave_conn_cs` words on `CS[2]`, `pack_data_txph`, `build_scan_rsp_payload`. |
| `llcp_state_machine_responses` | `LL_FEATURE_REQ`, one-shot `LL_VERSION_IND`, `LL_PING_REQ`, `LL_LENGTH_REQ`, `LL_TERMINATE_IND`, `LL_UNKNOWN_RSP`. |
| `gatt_server_full_bluez_discovery_and_rw_notify` | Full BlueZ discovery flow, `ATT_READ_REQ`, CCCD write, Control write -> `ack:ping` notify, `CID 0x0005` Command Reject. |
| `pack_et_entry_clamps_pti_to_4_bits` | `BLE_PTI_*` constants and clamping values `20` and `255` to `15 << 8` without overflowing bit `12`. |
| `pack_adv_txph_clamps_ad_len_to_31` | Clamps `ad_len` (`50`, `255`) to `31`, capping `txphadv >> 8` at `37`. |
| `em_base_reg_rejects_out_of_range_slot` | `#[should_panic]` verifying `em_base_reg(56)` panics on out-of-range slot. |
| `cs_em_ptr_words_rejects_out_of_range_cs` | `#[should_panic]` verifying `cs_em_ptr_words(12)` panics on out-of-range `CS` index. |
| `tx_queue_llcp_reservation_and_notification_backpressure` | Reserves slots `12..15` exclusively for `TxPrio::Control` and rejects payloads `> 27` bytes. |
| `rx_dispatch_prevents_passive_scan_hijack_and_ghost_connections` | Isolates `linklbl = 1`, verifies `AdvA` match on `linklbl = 0`, blocks post-stop ghost connections. |
| `llcp_channel_map_and_conn_update_validation` | Rejects `< 2` channels in `LL_CHANNEL_MAP_IND` and out-of-range intervals/timeouts in `LL_CONNECTION_UPDATE_IND`. |
| `conn_half_win_cap_and_supervision_wrap` | Short-interval `7.5 ms` capping, `8000 us` ceiling, and 28-bit `SLOTCLK` wrap-safe supervision timeout. |
| `adv_delay_stays_within_ble_spec_range` | `10,000` samples from `next_adv_delay_us(&mut 0)` stay within `0..=10_000` us. |
| `tx_power_clamping_and_cs_txrxcntl_mask` | `clamp_ble_tx_power_idx` against PHY limits and `ControlStruct::set_txrxcntl(0xffff)` masking to `0x000f`. |
| `gatt_cccd_handle_length_and_group_type_errors` | CCCD length/Indicate errors, Control overflow, invalid handles, grouping UUIDs, and `openmac_ble_gatt_notify` `-1` check. |

Run the suite on Linux with:

```sh title="Run openmac-ble host unit tests"
cargo test -p openmac-ble
```

:::see-also
- [[ble/rwble-registers-and-em|RW-BLE registers and Exchange Memory]]
- [[ble/advertising-and-scanning|Advertising, scanning, and scheduler]]
- [[ble/connections-and-llcp|Connections, timing, and LLCP]]
- [[ble/gatt-server-and-c-api|GATT server, ATT, and C ABI]]
- [[guides/ble|BLE controller and GATT server]]
:::
