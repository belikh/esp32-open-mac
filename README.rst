.. raw:: html

   <p align="right">
     <picture>
       <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/belikh/design/latest/packages/graphics/logo/jupiter-logo-dark.svg">
       <img alt="jupiter.au" src="https://raw.githubusercontent.com/belikh/design/latest/packages/graphics/logo/jupiter-logo-light.svg" width="260">
     </picture>
   </p>

   <h1>esp32-open-mac</h1>

.. meta::
   :description: Pure-Rust, zero-blob Wi-Fi MAC/PHY, BLE 5.0 GATT, dual-bank SDR, LTE, and multi-protocol radio stack for ESP32-S3 and ESP32.

Pure-Rust radio firmware for ESP32-S3 and ESP32 with zero proprietary binary blobs (``CONFIG_APP_NO_BLOBS=y``) and zero C source files in ``main/`` or ``components/``. It forks `esp32-open-mac/esp32-open-mac <https://github.com/esp32-open-mac/esp32-open-mac>`_ and replaces the vendored ``esp_phy``, ``esp_wifi``, ``btbb``, and ``btdm`` archives with Rust crates patched onto silicon mask ROM.

The Wi-Fi stack implements STA (Open, WPA2-PSK, WPA3-SAE), SoftAP (Open, WPA2-PSK), AP+STA concurrency, and encrypted IEEE 802.11s mesh (SAE Group 19, AMPE AES-SIV, PMF BIP-CMAC-128, HWMP with RANN, PERR recovery, proxy updates, and channel switching). On ESP32-S3 it adds 802.11n HT20/HT40, dynamic MCS0 to MCS7 rate control, and A-MPDU / Block Ack. Hardware CCMP-128 offload handles STA and SoftAP data frames (mesh uses software CCMP). Raw CSI streaming feeds Aquila, and a BLE 5.0 GATT peripheral runs alongside Wi-Fi.

The SDR stack adds dual-bank ping-pong I/Q capture into 8 MB Octal PSRAM, passive LTE cell locking with crystal-disciplined timing (CTDO), ``rtl_tcp`` IQ streaming, ``SPW1`` spectrum streaming, and blind LoRa/FSK parameter estimation. It includes live LTE ``PBCH/MIB`` decoding and a clean-room SoftSIM and UE stack. Twenty-five extra ``no_std`` crates span three protocol groups. The first group covers ELRS, proprietary RC, Nordic ESB, ANT+, DECT, MSS/3GPP NTN, COFDM/DVB-T, analogue voice with RDS, and Morse/CW. The second group covers CSI sensing, OpenDroneID, people counting, external SPI radios, MeshCore-compatible LoRa mesh, LoRaWAN Class A, and sub-GHz sensor decoders. The third group covers APRS/AX.25/KISS, POCSAG/FLEX paging, DMX512/sACN/Art-Net, IR, weak-signal beacons, LF time signals, SBS-1 ADS-B, wMBus/DSMR metering, building RF, and external component drivers. All transmit paths stay gated behind ``tx-lab`` (off by default, ``TX_LAB_HW_SYMS=0``). ESP32-S3 is verified on hardware for Wi-Fi, BLE, CSI, SDR, and LTE MIB. The newer protocol crates pass host tests, ``no_std`` checks, and ``clippy``. Legacy ESP32 is verified by blob-free compilation, linker-map checks, and host tests because no ESP32 board sits on the bench.

`Build and flash`_ · `Radio protocols`_ · `SDR, LTE and BLE`_ · `CSI sensing`_ · `ESPHome`_ · `Configuration`_ · `Test`_ · `Layout`_ · `Licence`_

.. raw:: html

   <table>
     <tr align="left"><th>Warning</th></tr>
     <tr><td>

Change ``CONFIG_OPENMAC_MESH_PASSPHRASE`` from ``openmac-test-mesh`` before you deploy hardware outside a test bench.

.. raw:: html

   </td></tr>
   </table>

|

.. raw:: html

   <p align="center"><picture><source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/belikh/design/latest/packages/github/graphics/rule/end-dark.svg"><img alt="" src="https://raw.githubusercontent.com/belikh/design/latest/packages/github/graphics/rule/end-light.svg" width="50%"></picture></p>

|

Build and flash
---------------

You need ESP-IDF v5.5.2 and the ``+esp`` Xtensa Rust toolchain from ``espup`` (with ``xtensa-esp-elf-clang`` and ``LIBCLANG_PATH``). Build either target with zero blobs:

.. code-block:: sh

   source "$IDF_PATH/export.sh"
   source "$HOME/export-esp.sh"

   # ESP32-S3 (240 MHz, optional 8 MB Octal PSRAM, 2-bank ping-pong SDR)
   idf.py -B build_s3 -D SDKCONFIG_DEFAULTS="sdkconfig.defaults;sdkconfig.defaults.esp32s3" build
   idf.py -B build_s3 -p /dev/ttyACM0 flash monitor

   # Legacy ESP32
   idf.py -B build_esp32 -D SDKCONFIG_DEFAULTS="sdkconfig.defaults;sdkconfig.defaults.esp32" build

The current ESP32-S3 binary is ``0x109540`` bytes (47% free in the ``0x1f0000`` app slot of ``partitions.csv``). When 8 MB Octal PSRAM is present, ``MacRuntime`` moves off ``.dram0.bss`` into PSRAM (falling back to internal DRAM if absent). That leaves ``59975`` bytes of internal DRAM free (``31744`` bytes largest block) and all three 64 KiB dump banks clear (``safe=[b0:1 b1:1 b2:1]``).

After one USB flash installs ``partitions.csv``, push updates and remote CLI commands over Wi-Fi or 802.11s mesh (with automatic rollback on failed boot):

.. code-block:: sh

   python3 tools/ota_flash.py 192.168.10.100 build_s3/esp32-open-mac.bin
   python3 tools/ota_flash.py 192.168.10.100 --cmd "sdr status"

Check the linker map, source tree, and ELF to confirm zero C sources, zero proprietary archives, and zero active ``tx-lab`` symbols:

.. code-block:: sh

   find main components -name '*.c'
   grep -E 'lib(phy|rtc|pp|net80211|core|coexist|mesh|smartconfig|espnow|btbb|btdm_app)\.a' build_s3/esp32-open-mac.map
   find components -type f \( -name '*.a' -o -name '*.bin' \)
   xtensa-esp32s3-elf-nm -C build_s3/esp32-open-mac.elf | grep -iE '(tx_lab|TxPermit|enable_tx_hw|openmac_sdr_tx|modulate_)' | grep -v demodulate_

All four commands produce no output on a clean build.

|

.. raw:: html

   <p align="center"><picture><source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/belikh/design/latest/packages/github/graphics/rule/end-dark.svg"><img alt="" src="https://raw.githubusercontent.com/belikh/design/latest/packages/github/graphics/rule/end-light.svg" width="50%"></picture></p>

|

Radio protocols
---------------

.. |signal-l| image:: https://raw.githubusercontent.com/belikh/design/latest/packages/github/graphics/icon/signal-light.svg#gh-light-mode-only
   :width: 20
.. |signal-d| image:: https://raw.githubusercontent.com/belikh/design/latest/packages/github/graphics/icon/signal-dark.svg#gh-dark-mode-only
   :width: 20
.. |wifi-l| image:: https://raw.githubusercontent.com/belikh/design/latest/packages/github/graphics/icon/wifi-light.svg#gh-light-mode-only
   :width: 20
.. |wifi-d| image:: https://raw.githubusercontent.com/belikh/design/latest/packages/github/graphics/icon/wifi-dark.svg#gh-dark-mode-only
   :width: 20
.. |pulse-l| image:: https://raw.githubusercontent.com/belikh/design/latest/packages/github/graphics/icon/pulse-light.svg#gh-light-mode-only
   :width: 20
.. |pulse-d| image:: https://raw.githubusercontent.com/belikh/design/latest/packages/github/graphics/icon/pulse-dark.svg#gh-dark-mode-only
   :width: 20
.. |sliders-l| image:: https://raw.githubusercontent.com/belikh/design/latest/packages/github/graphics/icon/sliders-light.svg#gh-light-mode-only
   :width: 20
.. |sliders-d| image:: https://raw.githubusercontent.com/belikh/design/latest/packages/github/graphics/icon/sliders-dark.svg#gh-dark-mode-only
   :width: 20
.. |topology-l| image:: https://raw.githubusercontent.com/belikh/design/latest/packages/github/graphics/icon/topology-light.svg#gh-light-mode-only
   :width: 20
.. |topology-d| image:: https://raw.githubusercontent.com/belikh/design/latest/packages/github/graphics/icon/topology-dark.svg#gh-dark-mode-only
   :width: 20
.. |globe-l| image:: https://raw.githubusercontent.com/belikh/design/latest/packages/github/graphics/icon/globe-light.svg#gh-light-mode-only
   :width: 20
.. |globe-d| image:: https://raw.githubusercontent.com/belikh/design/latest/packages/github/graphics/icon/globe-dark.svg#gh-dark-mode-only
   :width: 20
.. |phone-l| image:: https://raw.githubusercontent.com/belikh/design/latest/packages/github/graphics/icon/phone-light.svg#gh-light-mode-only
   :width: 20
.. |phone-d| image:: https://raw.githubusercontent.com/belikh/design/latest/packages/github/graphics/icon/phone-dark.svg#gh-dark-mode-only
   :width: 20
.. |bolt-l| image:: https://raw.githubusercontent.com/belikh/design/latest/packages/github/graphics/icon/bolt-light.svg#gh-light-mode-only
   :width: 20
.. |bolt-d| image:: https://raw.githubusercontent.com/belikh/design/latest/packages/github/graphics/icon/bolt-dark.svg#gh-dark-mode-only
   :width: 20
.. |cpu-l| image:: https://raw.githubusercontent.com/belikh/design/latest/packages/github/graphics/icon/cpu-light.svg#gh-light-mode-only
   :width: 20
.. |cpu-d| image:: https://raw.githubusercontent.com/belikh/design/latest/packages/github/graphics/icon/cpu-dark.svg#gh-dark-mode-only
   :width: 20
.. |monitor-l| image:: https://raw.githubusercontent.com/belikh/design/latest/packages/github/graphics/icon/monitor-light.svg#gh-light-mode-only
   :width: 20
.. |monitor-d| image:: https://raw.githubusercontent.com/belikh/design/latest/packages/github/graphics/icon/monitor-dark.svg#gh-dark-mode-only
   :width: 20

The ESP32-S3 RFPLL tunes across roughly 2.0 to 2.8 GHz (via the normal and 5/6 divider) with a 16 MS/s baseband dump engine. Protocols outside that range keep full DSP and framing in ``no_std`` Rust crates verified on synthetic host I/Q, and their CLI ``scan`` commands reject unsupported native RF tuning.

.. list-table::
   :header-rows: 1
   :widths: 22 18 22 38

   * - Crate
     - RF range
     - ESP32-S3 native RF
     - Scope
   * - |wifi-l| |wifi-d| ``rust_crate`` / ``openmac-wifi``
     - 2.4 GHz ISM
     - Supported (TX+RX)
     - STA, SoftAP, AP+STA, encrypted 802.11s mesh, HT20/HT40, A-MPDU/BA.
   * - |bolt-l| |bolt-d| ``openmac-ble``
     - 2.4 GHz ISM
     - Supported (TX+RX)
     - RW-BLE 5.0 controller, connectable peripheral, GATT server, Coex PTI, and promiscuous LL PDU sniffer (``sniff.rs``, PCAPNG DLT 256 export).
   * - |signal-l| |signal-d| ``openmac-lte``
     - B1/B7/B40/B41 (B3 host)
     - B40/B41/B7 DL+UL; B1 DL
     - PSS/SSS, 1/2/4-port ``PBCH/MIB``, ``PCFICH``/``PDCCH``/``PDSCH``, SoftSIM Milenage/EEA2/EIA2, L2/L3 UPER/NAS/IP, UL PHY (``PRACH``, ``SC-FDMA``, ``PUCCH``, ``PUSCH``, 4 ms ``HARQ``).
   * - |pulse-l| |pulse-d| ``openmac-elrs``
     - 2.4 GHz; 433/868/915 MHz
     - 2.4 GHz only
     - LoRa CSS (SF5 to SF10), FLRC (0.65/1.3 Mbps), FHSS, CRC-14/8/16, OTA codecs.
   * - |sliders-l| |sliders-d| ``openmac-rc``
     - 2.4 GHz ISM
     - Supported
     - Zero-float DSMX (PN64), FASST (7ch/Multi), Flysky AFHDS-2A, FrSky ACCST D16, and ``RcAutoScanner``.
   * - |cpu-l| |cpu-d| ``openmac-ism24``
     - 2.4 GHz ISM
     - Supported
     - Nordic ESB (1/2 Mbps, DPL, CRC-8/16, ACK payload) and ANT+ (Broadcast/Ack/Burst, HR, Bike Power, Speed/Cadence).
   * - |globe-l| |globe-d| ``openmac-ntn``
     - n256 S-band; L-band MSS
     - n256 DL (2170 to 2200 MHz)
     - WGS-84 Kepler Doppler/drift/TA engine, Rel-17 ``SIB19`` UPER, ``BCH(31,21)`` MSS DQPSK burst modem.
   * - |phone-l| |phone-d| ``openmac-dect``
     - 1880 to 1930 MHz
     - Host I/Q only
     - 1.152 Mbit/s GFSK, 24-slot 10 ms TDMA, ``R-CRC-16``/``X-CRC-4``, Q/N/P/M/C mux, RFPI.
   * - |monitor-l| |monitor-d| ``openmac-dvbt``
     - 174 to 862 MHz
     - Host I/Q (or downconverter)
     - ETSI EN 300 744 2K/8K COFDM, TPS ``BCH(67,53)``, punctured Viterbi (1/2 to 7/8), Forney, ``RS(204,188)``, MPEG-TS sync. Baseband rates (6.857, 8.000, 9.143 MS/s) fit the 16 MS/s dump engine.
   * - |signal-l| |signal-d| ``openmac-sdr`` (streaming and analysis)
     - 2.0 to 2.8 GHz
     - Supported (RX)
     - ``rtl_tcp`` IQ stream server (``stream.rs``), ``SPW1`` binary/JSON spectrum frames and airtime tracker (``spectrum.rs``), blind LoRa/FSK STFT estimator (``estimator.rs``), and browser waterfall viewer (``tools/waterfall/index.html``).
   * - |pulse-l| |pulse-d| ``openmac-audio``
     - Baseband I/Q
     - Host I/Q (or downconverter)
     - WBFM with de-emphasis, NBFM, IEC 62106 RDS 57 kHz BPSK (0A/0B/2A/2B), AM envelope and sync, USB/LSB Hilbert SSB, and CW BFO demodulators.
   * - |sliders-l| |sliders-d| ``openmac-cw``
     - Audio / GPIO
     - Supported (RX; TX gated)
     - ITU-R M.1677 Morse table, iambic A/B keyer, adaptive-EMA tone decoder, 40-char Koch trainer, beacon scheduler, and ``tx-lab`` waveform generator.
   * - |wifi-l| |wifi-d| ``openmac-sensing``
     - 2.4 GHz CSI
     - Supported (RX)
     - ``AQCI`` v1.1 zero-copy parser, subcarrier cleaning, Doppler/variance features, presence, 0.1 to 0.5 Hz breathing rate, gesture features, and ``mqtt_room`` JSON output.
   * - |signal-l| |signal-d| ``openmac-droneid``
     - 2.4 GHz BLE/Wi-Fi
     - Supported (RX)
     - ASTM F3411-22a OpenDroneID decoder (``0x0`` to ``0xF``, BLE AD ``0xFFFA``/``0xFFFC``, Wi-Fi Vendor IE and NaN SDF) with optional ECDSA-P256 verification.
   * - |topology-l| |topology-d| ``openmac-counting``
     - 2.4 GHz BLE/Wi-Fi
     - Supported (RX)
     - Multicast-filtering MAC classifier, epoch-salted SipHash-2-4 pseudonymiser, 256-slot burst-coalescing tracker, dwell buckets, and privacy-safe JSON output.
   * - |cpu-l| |cpu-d| ``openmac-radio``
     - Sub-GHz / 2.4 GHz
     - External SPI radio
     - Generic ``SpiBus`` and ``RadioHal`` drivers for SX1276/77/78/79, SX1262/68, SX1280 (LoRa/FLRC), and CC1101, raw OOK sampler, 64-slot duty-cycle limiter, and ``tx-lab`` gate.
   * - |topology-l| |topology-d| ``openmac-loramesh``
     - Sub-GHz / 2.4 GHz
     - External SPI radio
     - MeshCore-compatible multi-hop LoRa mesh framing, flood and route cache, duplicate table, 75/25 duty budget, optional CCM crypto, and companion frame codec.
   * - |signal-l| |signal-d| ``openmac-lorawan``
     - EU868 / AU915 / US915
     - External SPI radio
     - LoRaWAN 1.0.4 Class A MAC, OTAA/ABP join, AES-CMAC MIC and session keys, ``FCnt`` replay guard, RX1/RX2 windows, and sub-band duty-cycle limits.
   * - |sliders-l| |sliders-d| ``openmac-sensors``
     - 433 / 868 / 915 MHz
     - External SPI / OOK
     - Clean-room decoder registry, JSON and Home Assistant discovery formatters, Fine Offset WH65B, TFA KlimaLogg Pro, Oregon OSV3, and Neptune R900.
   * - |pulse-l| |pulse-d| ``openmac-aprs``
     - VHF / LoRa / TCP
     - Packet / TNC
     - AX.25 v2.0 UI and HDLC, KISS framing, ``WIDEn-N`` digipeater (RF TX gated), APRS position/weather/object codec, and APRS-IS parser/passcode helper.
   * - |phone-l| |phone-d| ``openmac-pager``
     - VHF / UHF / 821 MHz
     - External FSK (TX gated)
     - POCSAG 512/1200/2400 RX with BCH(31,21)+parity repair, multi-RIC filter, Skyper ``RIC 2504`` time, LBJ 821.2375 MHz, and ``tx-lab`` FLEX TX encoder.
   * - |sliders-l| |sliders-d| ``openmac-dmx``
     - RS-485 / Ethernet / Wi-Fi
     - Host / UART / UDP
     - DMX512-A framing, sACN/E1.31 multicast codec with priority and HTP arbitration, and Art-Net ``:6454`` ``ArtDmx``/``ArtPoll`` codec.
   * - |pulse-l| |pulse-d| ``openmac-ir``
     - 940 nm IR
     - RMT / GPIO
     - Pulse-train codec, NEC/NEC-ext, RC5/RC5X, RC6 Mode 0, SIRC (12/15/20), Samsung32, Sharp decoders and encoders, and CRC-16 NVS record format.
   * - |globe-l| |globe-d| ``openmac-beacon``
     - HF / VHF
     - Host / synth (TX gated)
     - WSPR Type-1, FT8 (CRC-14, Costas, tone map), QRSS/DFCW schedulers, and Si5351/APLL integer tuning plans gated by ``tx-lab``.
   * - |signal-l| |signal-d| ``openmac-timesig``
     - 40 / 60 / 77.5 kHz
     - External LF front-end
     - WWVB (AM and BPSK Hamming(31,26)), DCF77, MSF, and JJY frame decoders with BCD validation and an integer 1PPS holdover flywheel.
   * - |globe-l| |globe-d| ``openmac-adsb-client``
     - TCP feed
     - Network client
     - SBS-1/BaseStation CSV parser (``MSG,1`` to ``MSG,8``), 64-slot aircraft table with staleness eviction, and escaped JSON formatter.
   * - |sliders-l| |sliders-d| ``openmac-metering``
     - 868 MHz / UART
     - External radio / optical
     - EN 13757-4 wMBus (T1/C1/C2 3-out-of-6, CRC-16 ``0x3D65``) and Dutch P1/DSMR v4/v5 streaming ASCII parser with OBIS extraction.
   * - |cpu-l| |cpu-d| ``openmac-building-rf``
     - 433 / 868 MHz
     - External radio (TX gated)
     - Somfy RTS, CAME 12/24-bit, Dooya 40-bit (encoders gated by ``tx-lab``), EnOcean ERP1/ESP3, and KNX-RF 1.1 / eNet frame decoders.
   * - |cpu-l| |cpu-d| ``openmac-components``
     - I2C / SPI / PWM
     - External hardware
     - Integer Si5351 PLL/MultiSynth planner, AD9833 28-bit DDS tuning/control words, and clamped 500 to 2500 us servo PWM calculator.

|

.. raw:: html

   <p align="center"><picture><source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/belikh/design/latest/packages/github/graphics/rule/end-dark.svg"><img alt="" src="https://raw.githubusercontent.com/belikh/design/latest/packages/github/graphics/rule/end-light.svg" width="50%"></picture></p>

|

SDR, LTE and BLE
----------------

On ESP32-S3, ``openmac-sdr`` reserves Bank 1 and Bank 2 (``0x3fcc0000..0x3fce0000``, 128 KiB) for gapless dual-bank ping-pong capture at 16 MS/s. IRAM SWAR ``Boxcar8`` decimation writes into 8 MB Octal PSRAM, followed by Catmull-Rom 24:25 resampling to 1.92 MS/s. ``DUMP_CONFIG_IQ`` delivers spectrally inverted baseband (``I - jQ``), so the capture path negates ``q`` once.

BLE advertising retunes the shared RFPLL every ~50 ms. Run ``ble gatt off`` before off-channel SDR or LTE captures, then restore ``sdr freq 2412`` and ``ble gatt on OpenMAC-BLE``.

.. code-block:: text

   ble gatt off
   sdr status
   lte mib 2160 30
   lte loopback
   rc scan 2440 20
   sdr freq 2412
   ble gatt on OpenMAC-BLE

On the Brisbane bench (ESP32-S3R8 rev v0.2, zero modem, zero blobs), ``lte mib 2160 30`` decodes live 4-port Band 1 FDD ``PCI 151`` on attempt 1 (``bw=100PRB``, ``ports=4``, ``phich=norm/1/6``, ``snr=7.6dB``, ``overruns=0``). ``lte loopback`` finishes real-crypto Milenage, ``AUTS`` resync, ``EEA2``/``EIA2``, UDP, and TCP loopback in 34 ms. ``rc scan 2440 20`` completes in 221 ms.

``PCI 151`` and ``PCI 246`` are 20 MHz (``100 PRB``) cells, so their ``PDCCH`` spans beyond the 16 MS/s dump engine and ``lte sib`` reports that limit instead of faking a decode. Weaker ``2120 MHz PCI 246`` (``-37.4 dBFS``) currently reports positive SNR after timing-slope derotation but misses ``PBCH`` at the bench antenna position. ``lte0`` uses a custom raw L3 IPv4 lwIP netstack (no PPP or Ethernet framing) backed by 4-slot PSRAM rings, and stays ``down`` / ``0.0.0.0`` until a bearer attaches.

.. list-table::
   :header-rows: 1
   :widths: 38 62

   * - Command
     - Purpose
   * - |sliders-l| |sliders-d| ``sdr status`` / ``freq <mhz>`` / ``ring [ms]``
     - Inspect RAM/banks/CTDO state, tune the RFPLL with ``FastLockCache``, or probe Bank 2 ownership.
   * - |signal-l| |signal-d| ``sdr lte <mhz> [bursts]`` / ``sdr ctdo apply``
     - Passive PSS/SSS scan into PSRAM and apply crystal-offset corrections to 85 hardware frequency-memory slots.
   * - |signal-l| |signal-d| ``lte mib <mhz> [ms]`` / ``lte sib <mhz> [ms]``
     - Dual-bank ping-pong ``PBCH/MIB`` decode and ``SIB1/SIB2`` decode (when ``dl_bw_prb <= 50``).
   * - |cpu-l| |cpu-d| ``lte bands`` / ``lte status`` / ``lte loopback``
     - List B1/B3/B7/B40/B41 support, inspect bearer state, or run on-device Milenage/EEA2/EIA2/UDP/TCP loopback.
   * - |cpu-l| |cpu-d| ``lte sim status|load|save|clear`` / ``lte netif status|init``
     - Manage RAM/NVS SoftSIM profiles (``k`` and ``opc`` redacted) and initialise the ``lte0`` ``esp_netif`` bridge.
   * - |pulse-l| |pulse-d| ``elrs status|bands|scan <mhz> [ms]``
     - 2.4 GHz LoRa/FLRC scan; rejects 433, 868, and 915 MHz native tuning.
   * - |sliders-l| |sliders-d| ``rc status|scan <mhz> [ms]``
     - 2.4 GHz auto-scan across DSMX, FASST, AFHDS-2A, and FrSky ACCST D16.
   * - |cpu-l| |cpu-d| ``ism status|esb <mhz> [1|2] [ms]|ant [ch] [ms]``
     - 2.4 GHz Nordic ESB (1/2 Mbps) and ANT+ capture.
   * - |globe-l| |globe-d| ``ntn status|bands|orbit <preset> <mhz>|scan <mhz> [ms]``
     - Orbit Doppler/RTT calculator (LEO/MEO/GEO) and n256 S-band scan; rejects L-band.
   * - |phone-l| |phone-d| ``dect bands|scan`` / ``dvbt bands|scan``
     - Print band/baseband metadata and reject native RF tuning outside 2.0 to 2.8 GHz.
   * - |bolt-l| |bolt-d| ``ble gatt on [name]|off`` / ``ble status``
     - Start or stop the pure-Rust BLE 5.0 GATT peripheral and inspect IRQ counters.

|

.. raw:: html

   <p align="center"><picture><source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/belikh/design/latest/packages/github/graphics/rule/end-dark.svg"><img alt="" src="https://raw.githubusercontent.com/belikh/design/latest/packages/github/graphics/rule/end-light.svg" width="50%"></picture></p>

|

CSI sensing
-----------

On ESP32-S3, ``rust/openmac-csi`` extracts raw LLTF and HT-LTF subcarriers inline from RX DMA buffers with zero blobs. It latches per-frame RX AGC gain, reads hardware CFO and 1 us timestamps, locks baseband RX gain, and streams ``AQCI`` v1.1 UDP datagrams to Aquila (see `docs/guides/csi-sensing.md <docs/guides/csi-sensing.md>`_).

.. code-block:: text

   csi on 192.168.10.1 9100
   csi gain lock 40
   csi sweep ht20
   csi status

.. list-table::
   :header-rows: 1
   :widths: 34 66

   * - Command
     - Purpose
   * - |wifi-l| |wifi-d| ``csi on [ip] [port]`` / ``csi off``
     - Enable or stop CSI capture and ``AQCI`` v1.1 UDP streaming (default port ``9100``, serial-only if omitted).
   * - |sliders-l| |sliders-d| ``csi gain lock <idx>`` / ``auto``
     - Lock ESP32-S3 RX AGC gain via ``0x6001c02c`` or restore automatic gain control.
   * - |signal-l| |signal-d| ``csi sweep ht20`` / ``ht40`` / ``off``
     - Step RFPLL across 80 MHz (5-hop HT20 ``1,4,7,10,13`` or 3-hop HT40 ``5-,9-,13-`` at ``40 ms`` dwell).
   * - |topology-l| |topology-d| ``csi loop on`` / ``off``
     - Toggle the ``AQCI`` v1.1 ``loop_ccw`` flag (``0x02``) for bidirectional closure sweeps.
   * - |sliders-l| |sliders-d| ``csi rate <peer_ms> [global_ms]`` / ``filter probe|ht|all``
     - Throttle UDP CSI per TX peer and globally (default ``40 ms`` / ``15 ms``) and filter to sounding probes or HT frames.
   * - |pulse-l| |pulse-d| ``csi beacon <ms>`` / ``probe [ht20|ht40] [n]`` / ``dump [n]``
     - Emit autonomous HT20 sounding beacons, burst-send HT20/HT40 MCS0 probes, or hex-dump ``AQCI`` v1.1 frames to serial.

|

.. raw:: html

   <p align="center"><picture><source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/belikh/design/latest/packages/github/graphics/rule/end-dark.svg"><img alt="" src="https://raw.githubusercontent.com/belikh/design/latest/packages/github/graphics/rule/end-light.svg" width="50%"></picture></p>

|

ESPHome
-------

The ``openmac_wifi`` external component lives in `belikh/esphome-components <https://github.com/belikh/esphome-components>`_ and wires ``esp_wifi``, ``esp_phy``, ``80211_mac_rust``, and the HAL into ESPHome ``esp-idf`` builds with ``CONFIG_APP_NO_BLOBS=y``. Ready-to-compile configurations sit in `esphome/esp32s3-openmac.yaml <esphome/esp32s3-openmac.yaml>`_ and `esphome/esp32-openmac.yaml <esphome/esp32-openmac.yaml>`_.

.. code-block:: yaml

   external_components:
     - source: github://belikh/esphome-components
       components: [openmac_wifi]

   openmac_wifi:
     ht: true
     ampdu: true
     hw_crypto: true

Run ``esphome compile esphome/esp32s3-openmac.yaml`` with ESP-IDF v5.5.2 and the ``+esp`` Rust toolchain sourced. Both sample configs pin ``framework.version: 5.5.2`` to match the ESP-IDF toolchain and prevent ESPHome 2026.12 from enabling the ESP-IDF 6.1 ``__wrap_esp_log_format`` logger wrapper. Root `esp32-wifi.yaml <esp32-wifi.yaml>`_ is the ``svdtools`` SVD register patch for ``esp32.svd``.

|

.. raw:: html

   <p align="center"><picture><source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/belikh/design/latest/packages/github/graphics/rule/end-dark.svg"><img alt="" src="https://raw.githubusercontent.com/belikh/design/latest/packages/github/graphics/rule/end-light.svg" width="50%"></picture></p>

|

Configuration
-------------

.. |tag-l| image:: https://raw.githubusercontent.com/belikh/design/latest/packages/github/graphics/icon/tag-light.svg#gh-light-mode-only
   :width: 20
.. |tag-d| image:: https://raw.githubusercontent.com/belikh/design/latest/packages/github/graphics/icon/tag-dark.svg#gh-dark-mode-only
   :width: 20
.. |lock-l| image:: https://raw.githubusercontent.com/belikh/design/latest/packages/github/graphics/icon/lock-light.svg#gh-light-mode-only
   :width: 20
.. |lock-d| image:: https://raw.githubusercontent.com/belikh/design/latest/packages/github/graphics/icon/lock-dark.svg#gh-dark-mode-only
   :width: 20
.. |key-l| image:: https://raw.githubusercontent.com/belikh/design/latest/packages/github/graphics/icon/key-light.svg#gh-light-mode-only
   :width: 20
.. |key-d| image:: https://raw.githubusercontent.com/belikh/design/latest/packages/github/graphics/icon/key-dark.svg#gh-dark-mode-only
   :width: 20
.. |shield-l| image:: https://raw.githubusercontent.com/belikh/design/latest/packages/github/graphics/icon/shield-light.svg#gh-light-mode-only
   :width: 20
.. |shield-d| image:: https://raw.githubusercontent.com/belikh/design/latest/packages/github/graphics/icon/shield-dark.svg#gh-dark-mode-only
   :width: 20
.. |rust-l| image:: https://raw.githubusercontent.com/belikh/design/latest/packages/github/graphics/icon/rust-light.svg#gh-light-mode-only
   :width: 20
.. |rust-d| image:: https://raw.githubusercontent.com/belikh/design/latest/packages/github/graphics/icon/rust-dark.svg#gh-dark-mode-only
   :width: 20
.. |esp-l| image:: https://raw.githubusercontent.com/belikh/design/latest/packages/github/graphics/icon/esphome-light.svg#gh-light-mode-only
   :width: 20
.. |esp-d| image:: https://raw.githubusercontent.com/belikh/design/latest/packages/github/graphics/icon/esphome-dark.svg#gh-dark-mode-only
   :width: 20

Set startup defaults with ``idf.py menuconfig`` under *OpenMAC Network & Mesh Configuration*, or switch at runtime over the serial console CLI (``mode``, ``sta``, ``connect``, ``ap``, ``scan``, ``chan``, ``mesh``, ``ping``, ``csi``, ``ble``, ``sdr``, ``lte``, ``elrs``, ``rc``, ``ism``, ``ntn``, ``dect``, ``dvbt``).

.. list-table::
   :header-rows: 1
   :widths: 34 10 18 38

   * - Option
     - Type
     - Default
     - Purpose
   * - |wifi-l| |wifi-d| ``CONFIG_OPENMAC_DEFAULT_MODE``
     - choice
     - Mesh
     - Selects boot mode: Mesh, STA, AP, or AP+STA.
   * - |signal-l| |signal-d| ``CONFIG_OPENMAC_MESH_CHANNEL``
     - int
     - ``1``
     - Startup 2.4 GHz primary channel (1 to 13).
   * - |pulse-l| |pulse-d| ``CONFIG_OPENMAC_HT_ENABLE``
     - bool
     - ``y``
     - Enables 802.11n HT20, MCS0 to MCS7 rate control, and HT IEs.
   * - |pulse-l| |pulse-d| ``CONFIG_OPENMAC_HT40_ENABLE``
     - bool
     - ``n``
     - Enables 40 MHz HT40 channel width when supported by the peer.
   * - |sliders-l| |sliders-d| ``CONFIG_OPENMAC_AMPDU_ENABLE``
     - bool
     - ``y``
     - Enables TX A-MPDU aggregation and RX Block Ack reordering.
   * - |lock-l| |lock-d| ``CONFIG_OPENMAC_HW_CRYPTO_ENABLE``
     - bool
     - ``y``
     - Enables hardware CCMP-128 key slots for pairwise unicast STA and SoftAP data with software fallback. Mesh data frames always use software CCMP.
   * - |tag-l| |tag-d| ``CONFIG_OPENMAC_MESH_ID``
     - string
     - ``openmac-mesh``
     - 802.11s Mesh ID advertised in beacons and matched on peering.
   * - |key-l| |key-d| ``CONFIG_OPENMAC_MESH_PASSPHRASE``
     - string
     - ``openmac-test-mesh``
     - Pre-shared SAE passphrase for encrypted 802.11s peering.
   * - |shield-l| |shield-d| ``CONFIG_OPENMAC_MESH_PMF_ENABLE``
     - bool
     - ``y``
     - Negotiates Management Frame Protection with CCMP-128 and BIP-CMAC-128.
   * - |sliders-l| |sliders-d| ``CONFIG_OPENMAC_COEX_PTI_ENABLE``
     - bool
     - ``y`` (S3)
     - Programs hardware Packet Traffic Arbitration registers on ESP32-S3.

|

.. raw:: html

   <p align="center"><picture><source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/belikh/design/latest/packages/github/graphics/rule/end-dark.svg"><img alt="" src="https://raw.githubusercontent.com/belikh/design/latest/packages/github/graphics/rule/end-light.svg" width="50%"></picture></p>

|

Test
----

Run the workspace host suite across ``--all-features`` (766 tests across 109 suites, including ``tx-lab`` synthetic I/Q loopbacks and crypto parity checks):

.. code-block:: sh

   IDF_PATH=/path/to/esp-idf cargo test --workspace
   IDF_PATH=/path/to/esp-idf cargo test --workspace --all-features

All 38 Rust workspace crates compile without ``std`` (with the new standalone crates checked under both ``--no-default-features`` and ``--features alloc``).

.. raw:: html

   <details><summary><b>OpenWrt 802.11s peer configuration</b></summary>

Configure a 2.4 GHz ``mac80211`` mesh interface on OpenWrt (``wpad-mesh-mbedtls`` or ``wpad-mesh-openssl``):

.. code-block:: sh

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

Check established peers and DHCP leases on the router:

.. code-block:: sh

   iw dev mesh2g station dump | grep -E '^Station|mesh plink|authorized|MFP'
   cat /tmp/dhcp.leases

.. raw:: html

   </details>

|

.. raw:: html

   <p align="center"><picture><source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/belikh/design/latest/packages/github/graphics/rule/end-dark.svg"><img alt="" src="https://raw.githubusercontent.com/belikh/design/latest/packages/github/graphics/rule/end-light.svg" width="50%"></picture></p>

|

Layout
------

.. |router-l| image:: https://raw.githubusercontent.com/belikh/design/latest/packages/github/graphics/icon/router-light.svg#gh-light-mode-only
   :width: 20
.. |router-d| image:: https://raw.githubusercontent.com/belikh/design/latest/packages/github/graphics/icon/router-dark.svg#gh-dark-mode-only
   :width: 20
.. |file-l| image:: https://raw.githubusercontent.com/belikh/design/latest/packages/github/graphics/icon/file-light.svg#gh-light-mode-only
   :width: 20
.. |file-d| image:: https://raw.githubusercontent.com/belikh/design/latest/packages/github/graphics/icon/file-dark.svg#gh-dark-mode-only
   :width: 20

.. list-table::
   :header-rows: 1
   :widths: 34 66

   * - Path
     - Contents
   * - |rust-l| |rust-d| ``components/80211_mac_rust/``
     - Complete Rust 802.11 MAC (STA, AP, AP+STA, 802.11s mesh, SAE/AMPE/RSNA, rate control, A-MPDU/BA), C-Rust FFI, and MbedTLS crypto FFI.
   * - |signal-l| |signal-d| ``rust/openmac-phy/``, ``openmac-hal/``
     - Pure-Rust ESP32-S3 and ESP32 PHYs, DMA/TX/RX/crypto driver, and mask ROM bindings.
   * - |wifi-l| |wifi-d| ``rust/openmac-wifi/``, ``openmac-coex/``, ``openmac-csi/``
     - Clean-room ``esp_wifi`` shims, hardware Coex PTI, inline CSI extraction, and ``AQCI`` v1.1 streamer.
   * - |bolt-l| |bolt-d| ``rust/openmac-ble/``
     - Pure-Rust RW-BLE 5.0 controller, ``btbb`` init, connectable GATT server, and promiscuous LL PDU sniffer (``sniff.rs``).
   * - |cpu-l| |cpu-d| ``rust/openmac-sdr/``, ``openmac-lte/``
     - Dual-bank ping-pong SDR HAL, CTDO, ``rtl_tcp``/``SPW1`` streaming, blind LoRa/FSK estimator, ``tx-lab`` gate, LTE DL/UL PHY, SoftSIM Milenage/EEA2/EIA2, and UE L2/L3 stack.
   * - |globe-l| |globe-d| ``rust/openmac-{elrs,rc,ism24,dect,ntn,dvbt}/``
     - Six zero-dependency ``no_std`` multi-protocol PHY/MAC crates.
   * - |signal-l| |signal-d| ``rust/openmac-{audio,cw,sensing,droneid,counting}/``
     - Analogue voice and RDS, Morse/CW, CSI analytics, OpenDroneID F3411, and privacy-safe people counting crates.
   * - |topology-l| |topology-d| ``rust/openmac-{radio,loramesh,lorawan,sensors,aprs,pager,dmx,ir}/``
     - Generic SPI radio HAL, MeshCore-compatible LoRa mesh, LoRaWAN Class A, sub-GHz sensor decoders, APRS/AX.25/KISS, POCSAG/FLEX, DMX/sACN/Art-Net, and IR crates.
   * - |sliders-l| |sliders-d| ``rust/openmac-{beacon,timesig,adsb-client,metering,building-rf,components}/``
     - WSPR/FT8/QRSS beacons, LF time signals, SBS-1 ADS-B client, wMBus/DSMR metering, building RF, and external component drivers.
   * - |router-l| |router-d| ``rust/openmac-app/``, ``openmac-firmware/``
     - Serial CLI (``lte_cli.rs``, ``radio_cli.rs``), ``lte0`` netif bridge, A/B HTTP OTA server, and firmware crate root.
   * - |file-l| |file-d| ``main/``, ``components/esp_phy/``, ``components/esp_wifi/``
     - Public headers, Kconfig, and CMake shims only (zero ``.c`` source files).
   * - |sliders-l| |sliders-d| ``tools/ota_flash.py``, ``tools/waterfall/``
     - Host CLI for SHA-256 verified A/B OTA updates and remote commands, plus the single-file ``SPW1`` browser spectrum and waterfall client.
   * - |esp-l| |esp-d| ``esphome/``
     - ESPHome ``esp-idf`` configs referencing ``openmac_wifi`` in ``belikh/esphome-components``.
   * - |topology-l| |topology-d| ``docs-src/``, ``docs/``
     - Project documentation built with ``jupiter-docs`` and published to ``docs.jupiter.au``.
   * - |file-l| |file-d| ``license/BLOB_AUDIT.md``
     - Inventory of removed proprietary archives, mask ROM bindings, and open-source replacements.

|

.. raw:: html

   <p align="center"><picture><source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/belikh/design/latest/packages/github/graphics/rule/end-dark.svg"><img alt="" src="https://raw.githubusercontent.com/belikh/design/latest/packages/github/graphics/rule/end-light.svg" width="50%"></picture></p>

|

Licence
-------

Original project code is under the MIT licence; see `license/LICENSE.md <license/LICENSE.md>`_. Clean-room ``esp_wifi`` wrappers and retained Espressif component headers keep their Apache-2.0 notices in `license/LICENSE.esp32-wifi-lib.txt <license/LICENSE.esp32-wifi-lib.txt>`_, and `license/BLOB_AUDIT.md <license/BLOB_AUDIT.md>`_ records every removed binary archive.

Full guides and reference pages live in `docs/index.md <docs/index.md>`_ and on `docs.jupiter.au <https://docs.jupiter.au/esp32-open-mac/>`_. Upstream hardware documentation comes from `esp32-open-mac/esp32-open-mac <https://github.com/esp32-open-mac/esp32-open-mac>`__ and the `open-source ESP32 Wi-Fi MAC write-up <https://zeus.ugent.be/blog/23-24/open-source-esp32-wifi-mac/>`_.

|

.. raw:: html

   <p align="center"><picture><source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/belikh/design/latest/packages/github/graphics/rule/end-dark.svg"><img alt="" src="https://raw.githubusercontent.com/belikh/design/latest/packages/github/graphics/rule/end-light.svg" width="50%"></picture></p>

|

.. raw:: html

   <p align="right"><sub>jupiter.au</sub></p>
