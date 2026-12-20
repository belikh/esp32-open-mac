---
title: Operating modes and OpenWrt mesh
summary: Configure STA, SoftAP, AP+STA, and encrypted IEEE 802.11s mesh modes at boot or runtime, and peer with an OpenWrt router.
section: guides
order: 10
icon: router
audience: users
status: stable
---

`esp32-open-mac` supports four IEEE 802.11 operating modes across three `esp_netif` interfaces: `WIFI_STA_DEF`, `WIFI_AP_DEF`, and `OPENMAC_MESH`. Select the startup mode with `CONFIG_OPENMAC_DEFAULT_MODE` in `menuconfig`, or switch at runtime via `esp_wifi_set_mode()` and the serial CLI (`CONFIG_OPENMAC_BENCH_CLI=y`).

## Operating modes

Each mode shares the pure-Rust 802.11 [[term:MAC]] in `components/80211_mac_rust/rust_crate/`.

| Mode | CLI argument | Security and limits |
| --- | --- | --- |
| 802.11s Mesh | `mode mesh [ch]` | [[term:SAE]] Group 19 (H2E and Hunting-and-Pecking), [[term:AMPE]] AES-SIV, [[term:PMF]] BIP-CMAC-128, [[term:HWMP]] with [[term:RANN]], PERR recovery, proxy updates, and channel switching. Software [[term:CCMP-128]] protects four-address data frames. |
| Station (STA) | `mode sta` | Open, WPA2-PSK, and WPA3-SAE with PMF capable enabled. Hardware [[term:CCMP-128]] offload with software fallback. |
| SoftAP (AP) | `mode ap` | Open or WPA2-PSK (minimum 8-character passphrase), up to 8 clients (`cfg.ap.max_connection = 8`), beacon interval 100 TU. Hardware [[term:CCMP-128]] offload with software fallback. |
| AP+STA | `mode apsta` | Runs STA and SoftAP virtual interfaces together. |

When `sdkconfig.defaults` is applied, the firmware boots into 802.11s mesh mode with DHCP enabled (`CONFIG_OPENMAC_MESH_DHCP=y`). Without `sdkconfig.defaults`, Kconfig defaults mesh IPv4 to static `192.168.10.2`, netmask `255.255.255.0`, and gateway `192.168.10.1`. On ESP32-S3, `CONFIG_OPENMAC_HT_ENABLE=y` and `CONFIG_OPENMAC_AMPDU_ENABLE=y` turn on HT20, MCS0 to MCS7 rate control, and [[term:A-MPDU]]/Block Ack; `CONFIG_OPENMAC_HT40_ENABLE` defaults to `n`.

:::warning
Change `CONFIG_OPENMAC_MESH_PASSPHRASE` from `openmac-test-mesh` before deploying a node outside a test bench.
:::

## Switch modes over the serial CLI

Type `help` on the serial console to print every available command. Run these sequences to test Station, SoftAP, and mesh modes without reflashing.

```text title="Connect as a WPA3 station"
mode sta
sta MyNetwork MyPassphrase wpa3
connect
status
```

Pass `-` for the passphrase when joining an open network (`sta OpenNet - open`). The optional fourth argument accepts `open`, `wpa2`, `wpa3`, or `auto`.

```text title="Start a WPA2 SoftAP"
mode ap
ap OpenMacAP MyPassphrase
status
```

Passing a passphrase shorter than 8 characters starts an Open SoftAP. Use `deauth [aid]` to disconnect an associated client.

```text title="Configure 802.11s mesh at runtime"
mode mesh 1
mesh openmac-mesh replace-with-your-passphrase nonroot
dhcp on
status
```

Replace `nonroot` with `root` to announce proactive [[term:HWMP]] [[term:RANN]] frames. Switch to a static address with `ip 192.168.10.2 255.255.255.0 192.168.10.1` after running `dhcp off`.

```text title="Change channel width and test connectivity"
chan 6 40+
ping 192.168.10.1 10
```

`chan` and `csa` accept channels `1` to `13` with optional `20`, `40+`, or `40-`. See [[reference/cli-commands|CLI command reference]] for `iperf`, `scan`, and `mac`.

## Pair with an OpenWrt mesh router

Configure a 2.4 GHz `mac80211` mesh interface on OpenWrt with `wpad-mesh-mbedtls` or `wpad-mesh-openssl` installed.

1. Match `channel`, `mesh_id`, and `key` to your node's Kconfig values (`CONFIG_OPENMAC_MESH_CHANNEL`, `CONFIG_OPENMAC_MESH_ID`, and `CONFIG_OPENMAC_MESH_PASSPHRASE`).
2. Apply the wireless, network, and DHCP UCI settings below (`192.168.10.1` matches the default `CONFIG_OPENMAC_MESH_GATEWAY`).
3. Reload wireless services and inspect peer state.

```sh title="OpenWrt UCI mesh configuration"
uci set wireless.radio1.channel='1'
uci set wireless.radio1.htmode='HT20'

uci set wireless.mesh2g='wifi-iface'
uci set wireless.mesh2g.device='radio1'
uci set wireless.mesh2g.ifname='mesh2g'
uci set wireless.mesh2g.network='openmac'
uci set wireless.mesh2g.mode='mesh'
uci set wireless.mesh2g.mesh_id='openmac-mesh'
uci set wireless.mesh2g.encryption='sae'
uci set wireless.mesh2g.key='replace-with-your-passphrase'
uci set wireless.mesh2g.ieee80211w='1'
uci set wireless.mesh2g.mesh_fwding='1'

uci set network.openmac='interface'
uci set network.openmac.proto='static'
uci set network.openmac.ipaddr='192.168.10.1'
uci set network.openmac.netmask='255.255.255.0'

uci set dhcp.openmac='dhcp'
uci set dhcp.openmac.interface='openmac'
uci set dhcp.openmac.start='100'
uci set dhcp.openmac.limit='100'
uci set dhcp.openmac.leasetime='12h'
uci set dhcp.openmac.dhcpv4='server'

uci commit wireless
uci commit network
uci commit dhcp
wifi reload
```

Check established [[term:AMPE]] peering, authorisation, Management Frame Protection, and DHCP leases on the router:

```sh title="Verify mesh peer on OpenWrt"
iw dev mesh2g station dump | grep -E '^Station|mesh plink|authorized|MFP'
cat /tmp/dhcp.leases
```

An active peer reports `mesh plink: ESTAB`, `authorized: yes`, and `MFP: yes`. OpenWrt device names (`radio1`) vary by board, so confirm your 2.4 GHz radio name with `uci show wireless` before committing.

:::see-also
- [[guides/ota-and-coex|OTA updates and BLE coexistence]]
- [[guides/csi-sensing|CSI sensing and Aquila streaming]]
- [[reference/cli-commands|CLI command reference]]
- [[reference/configuration|Configuration reference]]
:::
