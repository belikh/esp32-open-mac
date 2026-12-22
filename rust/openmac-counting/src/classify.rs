//! BLE and Wi-Fi MAC address classification (drops multicast/broadcast addresses).

/// Address privacy/allocation classification for Wi-Fi and BLE frames.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MacClass {
    /// BLE public IEEE address.
    BlePublic,
    /// BLE random static address (`addr_random == true`, MSBs `0b11`).
    BleRandomStatic,
    /// BLE non-resolvable private address (`addr_random == true`, MSBs `0b00`).
    BleNonResolvablePrivate,
    /// BLE resolvable private address (`addr_random == true`, MSBs `0b01`).
    BleResolvablePrivate,
    /// BLE reserved random address (`addr_random == true`, MSBs `0b10`).
    BleRandomReserved,
    /// Wi-Fi globally unique OUI address (`mac[0] & 0x02 == 0`).
    WifiGlobalOui,
    /// Wi-Fi locally administered / randomised address (`mac[0] & 0x02 != 0`).
    WifiRandomisedLocal,
    /// Multicast or broadcast address (`mac[0] & 0x01 != 0` or `FF:FF:FF:FF:FF:FF`).
    Multicast,
}

impl MacClass {
    /// Return `true` if this address class is eligible for people counting.
    #[inline]
    pub const fn is_countable(self) -> bool {
        !matches!(self, Self::Multicast | Self::BleRandomReserved)
    }

    /// Return `true` if the address rotates / is randomised for tracking resistance.
    #[inline]
    pub const fn is_randomised(self) -> bool {
        matches!(
            self,
            Self::WifiRandomisedLocal | Self::BleNonResolvablePrivate | Self::BleResolvablePrivate
        )
    }
}

/// Return `true` when the IEEE I/G multicast bit (`mac[0] & 1`) is set.
#[inline]
pub const fn is_multicast(mac: [u8; 6]) -> bool {
    (mac[0] & 0x01) != 0
}

/// Classify a Wi-Fi transmitter MAC address (`MSB-first`).
pub const fn classify_wifi_mac(mac: [u8; 6]) -> MacClass {
    if is_multicast(mac) {
        MacClass::Multicast
    } else if (mac[0] & 0x02) != 0 {
        MacClass::WifiRandomisedLocal
    } else {
        MacClass::WifiGlobalOui
    }
}

/// Classify a BLE advertiser address (`MSB-first`, `addr_random` from PDU TxAdd bit).
pub const fn classify_ble_mac(mac: [u8; 6], addr_random: bool) -> MacClass {
    // Drop broadcast FF:FF:FF:FF:FF:FF unconditionally.
    if mac[0] == 0xFF
        && mac[1] == 0xFF
        && mac[2] == 0xFF
        && mac[3] == 0xFF
        && mac[4] == 0xFF
        && mac[5] == 0xFF
    {
        return MacClass::Multicast;
    }
    if !addr_random {
        return if is_multicast(mac) {
            MacClass::Multicast
        } else {
            MacClass::BlePublic
        };
    }
    match mac[0] >> 6 {
        0b11 => MacClass::BleRandomStatic,
        0b01 => MacClass::BleResolvablePrivate,
        0b00 => MacClass::BleNonResolvablePrivate,
        _ => MacClass::BleRandomReserved,
    }
}

/// Return the 3-byte OUI for globally administered unicast addresses only.
pub const fn oui(mac: [u8; 6], class: MacClass) -> Option<[u8; 3]> {
    match class {
        MacClass::WifiGlobalOui | MacClass::BlePublic => Some([mac[0], mac[1], mac[2]]),
        _ => None,
    }
}
