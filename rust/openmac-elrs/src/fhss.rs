//! Deterministic binding-UID to FHSS channel hopping table generator (clean-room).

use crate::band::{BandId, BandProfile};
use crate::{ElrsError, ElrsResult};

/// Maximum hopping sequence capacity supported without heap allocation.
pub const FHSS_MAX_CHANNELS: usize = 80;

/// Deterministic ExpressLRS-style Frequency-Hopping Spread Spectrum table.
///
/// Generated via a clean-room seeded Fisher-Yates shuffle derived from the 6-byte binding UID,
/// band identifier, and channel count. Slot `0` is pinned to the centre sync channel so
/// receivers can re-acquire predictably.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FhssTable<const MAX_CH: usize = FHSS_MAX_CHANNELS> {
    uid: [u8; 6],
    band: BandId,
    num_channels: usize,
    sync_channel: u16,
    channels: [u16; MAX_CH],
    index: usize,
}

impl<const MAX_CH: usize> FhssTable<MAX_CH> {
    /// Generates a deterministic hopping sequence for `uid` across `num_channels` on `band`.
    pub fn new(uid: [u8; 6], band: BandId, num_channels: u16) -> ElrsResult<Self> {
        let count = num_channels as usize;
        if count == 0 || count > MAX_CH {
            return Err(ElrsError::InvalidArg);
        }
        let profile = BandProfile::by_id(band);
        // Ensure the highest channel index stays inside the band bounds.
        profile.channel_freq_hz(num_channels - 1)?;

        let sync_ch = num_channels / 2;
        let mut channels = [0u16; MAX_CH];

        // Fill table with 0..num_channels, placing sync_ch at slot 0.
        channels[0] = sync_ch;
        let mut fill = 1usize;
        for ch in 0..num_channels {
            if ch != sync_ch {
                channels[fill] = ch;
                fill += 1;
            }
        }

        // Fisher-Yates shuffle slots 1..count using a SplitMix64 PRNG seeded from UID + band.
        let mut rng = SplitMix64::from_uid(&uid, band, num_channels);
        if count > 2 {
            for i in (2..count).rev() {
                let j = 1 + (rng.next_u64() as usize % i);
                channels.swap(i, j);
            }
        }

        Ok(Self {
            uid,
            band,
            num_channels: count,
            sync_channel: sync_ch,
            channels,
            index: 0,
        })
    }

    /// Creates a table using the selected band's default channel count (e.g. 80 on 2.4 GHz).
    pub fn new_default(uid: [u8; 6], band: BandId) -> ElrsResult<Self> {
        let count = BandProfile::by_id(band).default_num_channels;
        Self::new(uid, band, count)
    }

    /// Returns the binding UID that seeded this table.
    #[inline]
    pub const fn uid(&self) -> [u8; 6] {
        self.uid
    }

    /// Returns the RF band identifier.
    #[inline]
    pub const fn band(&self) -> BandId {
        self.band
    }

    /// Number of channels in one full hop cycle.
    #[inline]
    pub const fn len(&self) -> usize {
        self.num_channels
    }

    /// Always `false` for constructed tables (`num_channels >= 1`).
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.num_channels == 0
    }

    /// Returns the designated centre sync channel pinned to slot `0`.
    #[inline]
    pub const fn sync_channel(&self) -> u16 {
        self.sync_channel
    }

    /// Returns the current hop slot index (`0..len()`).
    #[inline]
    pub const fn current_index(&self) -> usize {
        self.index
    }

    /// Returns the RF channel number at the current hop slot.
    #[inline]
    pub const fn current_channel(&self) -> u16 {
        self.channels[self.index]
    }

    /// Returns the RF channel number at slot `idx` (wrapped modulo `len()`).
    #[inline]
    pub const fn channel_at(&self, idx: usize) -> u16 {
        self.channels[idx % self.num_channels]
    }

    /// Returns the centre frequency in Hz for slot `idx` (wrapped modulo `len()`).
    #[inline]
    pub const fn freq_hz_at(&self, idx: usize) -> ElrsResult<u32> {
        BandProfile::by_id(self.band).channel_freq_hz(self.channel_at(idx))
    }

    /// Advances the hop cursor by one slot (wrapping at `len()`) and returns the new channel.
    #[inline]
    pub fn next_channel(&mut self) -> u16 {
        self.index = (self.index + 1) % self.num_channels;
        self.channels[self.index]
    }

    /// Resets the hop cursor to an explicit slot index (wrapped modulo `len()`).
    #[inline]
    pub fn set_index(&mut self, idx: usize) {
        self.index = idx % self.num_channels;
    }

    /// Aligns the hop cursor to a received `Sync` frame's `fhss_index`.
    #[inline]
    pub fn sync_to(&mut self, fhss_index: u8) -> u16 {
        self.index = (fhss_index as usize) % self.num_channels;
        self.channels[self.index]
    }
}

/// Small clean-room SplitMix64 PRNG used strictly for deterministic FHSS shuffling.
struct SplitMix64(u64);

impl SplitMix64 {
    fn from_uid(uid: &[u8; 6], band: BandId, num_channels: u16) -> Self {
        let mut h: u64 = 0xCBF2_9CE4_8422_2325;
        for &b in uid {
            h ^= b as u64;
            h = h.wrapping_mul(0x0100_0000_01B3);
        }
        h ^= (band as u8) as u64;
        h = h.wrapping_mul(0x0100_0000_01B3);
        h ^= num_channels as u64;
        h = h.wrapping_mul(0x0100_0000_01B3);
        Self(h)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fhss_permutation_and_determinism() {
        let uid = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66];
        let a = FhssTable::<80>::new_default(uid, BandId::Band2G4).unwrap();
        let b = FhssTable::<80>::new_default(uid, BandId::Band2G4).unwrap();
        assert_eq!(a, b);
        assert_eq!(a.len(), 80);
        assert_eq!(a.channel_at(0), a.sync_channel());

        let mut seen = [false; 80];
        for i in 0..80 {
            let ch = a.channel_at(i) as usize;
            assert!(!seen[ch], "duplicate channel {ch}");
            seen[ch] = true;
            assert!(a.freq_hz_at(i).is_ok());
        }

        let other = FhssTable::<80>::new_default([0x66, 0x55, 0x44, 0x33, 0x22, 0x11], BandId::Band2G4).unwrap();
        assert_ne!(a.channels, other.channels);
    }
}
