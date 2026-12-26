//! Publish/Subscribe service discovery matching: 6-byte Service IDs,
//! length-prefixed matching filters, and SRF Bloom filter stubs.

use crate::attr::{SdaAttr, ServiceControlType};
use crate::NanError;

/// Maximum matching filter bytes stored in a fixed-capacity [`ServiceEntry`].
pub const MAX_FILTER_BYTES: usize = 64;

/// 6-byte SHA-256 prefix identifying a NAN service.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ServiceId(pub [u8; 6]);

impl ServiceId {
    pub const fn as_bytes(&self) -> &[u8; 6] {
        &self.0
    }
}

/// Zero-copy iterator over length-prefixed Matching Filter components.
///
/// Format: repeated `[length: u8, value: [u8; length]]`. A zero-length entry
/// represents a wildcard that matches any value at that position.
#[derive(Clone, Copy, Debug)]
pub struct MatchingFilterIter<'a> {
    buf: &'a [u8],
    pos: usize,
    done: bool,
}

impl<'a> MatchingFilterIter<'a> {
    pub const fn new(buf: &'a [u8]) -> Self {
        Self {
            buf,
            pos: 0,
            done: false,
        }
    }
}

impl<'a> Iterator for MatchingFilterIter<'a> {
    type Item = Result<&'a [u8], NanError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done || self.pos >= self.buf.len() {
            return None;
        }
        let len = match self.buf.get(self.pos) {
            Some(&b) => b as usize,
            None => {
                self.done = true;
                return Some(Err(NanError::InvalidFilter));
            }
        };
        let start = match self.pos.checked_add(1) {
            Some(s) => s,
            None => {
                self.done = true;
                return Some(Err(NanError::InvalidFilter));
            }
        };
        let end = match start.checked_add(len) {
            Some(e) if e <= self.buf.len() => e,
            _ => {
                self.done = true;
                return Some(Err(NanError::InvalidFilter));
            }
        };
        self.pos = end;
        Some(Ok(&self.buf[start..end]))
    }
}

/// Compare a TX matching filter against an RX matching filter according to NAN rules.
///
/// For every pair of entries at the same index, a match succeeds if either entry is
/// empty (wildcard) or both byte slices are identical. If one filter has fewer entries
/// than the other, trailing entries are treated as wildcards.
///
/// Malformed (truncated) filters return `Err(NanError::InvalidFilter)`.
pub fn matching_filters_match(local_filter: &[u8], peer_filter: &[u8]) -> Result<bool, NanError> {
    let mut a = MatchingFilterIter::new(local_filter);
    let mut b = MatchingFilterIter::new(peer_filter);
    loop {
        match (a.next(), b.next()) {
            (Some(Err(e)), _) | (_, Some(Err(e))) => return Err(e),
            (Some(Ok(x)), Some(Ok(y))) => {
                if !x.is_empty() && !y.is_empty() && x != y {
                    return Ok(false);
                }
            }
            (None, None) => return Ok(true),
            // Remaining entries in the longer filter are allowed if the prefix matched.
            (Some(Ok(_)), None) | (None, Some(Ok(_))) => {
                // Still validate the remainder of the longer filter for truncation.
                for res in a.by_ref() {
                    let _ = res?;
                }
                for res in b.by_ref() {
                    let _ = res?;
                }
                return Ok(true);
            }
        }
    }
}

/// Service Response Filter (SRF) Bloom filter stub.
///
/// Supports parsing the SRF control byte (`type = Bloom`, `include` flag, and
/// `bloom_filter_index` `0..=3`) and testing MAC membership against the bitset
/// using a lightweight clean-room FNV-1a stub hash. Replace the stub hash with
/// the full specification CRC32-based hash family for air-interoperable SRF filtering.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BloomFilter<'a> {
    pub include: bool,
    pub index: u8,
    pub bits: &'a [u8],
}

impl<'a> BloomFilter<'a> {
    /// Parse a Bloom filter from a raw Service Response Filter byte slice.
    pub fn from_srf(srf: &'a [u8]) -> Result<Self, NanError> {
        let ctrl = *srf.first().ok_or(NanError::InvalidFilter)?;
        let is_bloom = (ctrl & 0x01) == 0;
        if !is_bloom {
            return Err(NanError::InvalidFieldValue);
        }
        let include = (ctrl & 0x02) != 0;
        let index = (ctrl >> 2) & 0x03;
        let bits = &srf[1..];
        if bits.is_empty() {
            return Err(NanError::InvalidFilter);
        }
        Ok(Self {
            include,
            index,
            bits,
        })
    }

    /// Test whether a bit index is set in the Bloom filter bitset.
    pub fn test_bit(&self, bit_index: usize) -> bool {
        let byte_idx = bit_index / 8;
        let bit_offset = bit_index % 8;
        match self.bits.get(byte_idx) {
            Some(&b) => (b & (1u8 << bit_offset)) != 0,
            None => false,
        }
    }

    /// Stub membership test for a 6-byte MAC address.
    ///
    /// Computes 4 independent bit positions from FNV-1a seeded by `self.index`
    /// and checks that all 4 bits are set.
    pub fn might_contain_mac(&self, mac: [u8; 6]) -> bool {
        let total_bits = self.bits.len().saturating_mul(8);
        if total_bits == 0 {
            return false;
        }
        for round in 0u8..4 {
            let h = stub_hash(mac, self.index, round);
            let bit = (h as usize) % total_bits;
            if !self.test_bit(bit) {
                return false;
            }
        }
        true
    }
}

/// Deterministic FNV-1a stub hash used by [`BloomFilter::might_contain_mac`].
fn stub_hash(mac: [u8; 6], index: u8, round: u8) -> u32 {
    let mut hash: u32 = 0x811C_9DC5 ^ ((index as u32) << 8) ^ (round as u32);
    for b in mac {
        hash ^= b as u32;
        hash = hash.wrapping_mul(0x0100_0193);
    }
    hash
}

/// Local service role registered in [`DiscoveryMatcher`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServiceRole {
    Publish,
    Subscribe,
}

/// Registered local Publish or Subscribe service entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ServiceEntry {
    pub role: ServiceRole,
    pub instance_id: u8,
    pub service_id: ServiceId,
    filter: [u8; MAX_FILTER_BYTES],
    filter_len: usize,
}

impl ServiceEntry {
    pub fn new(
        role: ServiceRole,
        instance_id: u8,
        service_id: ServiceId,
        filter: &[u8],
    ) -> Result<Self, NanError> {
        if filter.len() > MAX_FILTER_BYTES {
            return Err(NanError::BufferTooSmall);
        }
        let mut buf = [0u8; MAX_FILTER_BYTES];
        buf[..filter.len()].copy_from_slice(filter);
        Ok(Self {
            role,
            instance_id,
            service_id,
            filter: buf,
            filter_len: filter.len(),
        })
    }

    pub fn filter(&self) -> &[u8] {
        &self.filter[..self.filter_len]
    }
}

/// Match result produced when an incoming SDA matches a local service entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DiscoveryMatch {
    pub local_instance_id: u8,
    pub peer_instance_id: u8,
    pub peer_mac: [u8; 6],
    pub service_id: ServiceId,
}

/// Fixed-capacity, alloc-free Publish/Subscribe discovery matcher.
pub struct DiscoveryMatcher<const MAX_SERVICES: usize> {
    entries: [Option<ServiceEntry>; MAX_SERVICES],
}

impl<const MAX_SERVICES: usize> Default for DiscoveryMatcher<MAX_SERVICES> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const MAX_SERVICES: usize> DiscoveryMatcher<MAX_SERVICES> {
    pub const fn new() -> Self {
        Self {
            entries: [None; MAX_SERVICES],
        }
    }

    pub fn register(&mut self, entry: ServiceEntry) -> Result<(), NanError> {
        if self
            .entries
            .iter()
            .flatten()
            .any(|e| e.instance_id == entry.instance_id)
        {
            return Err(NanError::DuplicateEntry);
        }
        for slot in self.entries.iter_mut() {
            if slot.is_none() {
                *slot = Some(entry);
                return Ok(());
            }
        }
        Err(NanError::TableFull)
    }

    pub fn remove(&mut self, instance_id: u8) -> Result<(), NanError> {
        for slot in self.entries.iter_mut() {
            if matches!(slot, Some(e) if e.instance_id == instance_id) {
                *slot = None;
                return Ok(());
            }
        }
        Err(NanError::NotFound)
    }

    pub fn len(&self) -> usize {
        self.entries.iter().filter(|e| e.is_some()).count()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Attempt to match an incoming [`SdaAttr`] against registered local services.
    ///
    /// Matches require:
    /// - Complementary roles (`Publish` <-> `Subscribe`).
    /// - Exact 6-byte `service_id` match.
    /// - Matching filter compatibility (when the peer provides a matching filter).
    pub fn match_sda(
        &self,
        peer_mac: [u8; 6],
        sda: &SdaAttr<'_>,
    ) -> Result<Option<DiscoveryMatch>, NanError> {
        let peer_role = match sda.service_control.control_type()? {
            ServiceControlType::Publish => ServiceRole::Publish,
            ServiceControlType::Subscribe => ServiceRole::Subscribe,
            ServiceControlType::FollowUp => return Ok(None),
        };
        let peer_filter = sda.matching_filter.unwrap_or(&[]);

        for entry in self.entries.iter().flatten() {
            if entry.role == peer_role {
                continue;
            }
            if entry.service_id != sda.service_id {
                continue;
            }
            if matching_filters_match(entry.filter(), peer_filter)? {
                return Ok(Some(DiscoveryMatch {
                    local_instance_id: entry.instance_id,
                    peer_instance_id: sda.instance_id,
                    peer_mac,
                    service_id: sda.service_id,
                }));
            }
        }
        Ok(None)
    }
}
