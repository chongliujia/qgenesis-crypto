//! Bit positions and Hamming distance for non-sensitive inputs only.

/// A validated position in `0..64`, numbered from the least significant bit.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct BitIndex64(u32);

impl BitIndex64 {
    /// Reject out-of-range positions without truncating or wrapping them.
    #[must_use]
    pub(crate) const fn new(index: u32) -> Option<Self> {
        if index < u64::BITS {
            Some(Self(index))
        } else {
            None
        }
    }

    /// Return the original position.
    #[must_use]
    pub(crate) const fn get(self) -> u32 {
        self.0
    }

    /// Return the word with only this bit set.
    #[must_use]
    pub(crate) const fn mask(self) -> u64 {
        // The private field and checked constructor guarantee a shift below 64.
        1_u64 << self.0
    }
}

// B05 requires both endpoints to work in constant expressions.
const _: () = {
    assert!(matches!(BitIndex64::new(0), Some(i) if i.get() == 0 && i.mask() == 1));
    assert!(
        matches!(BitIndex64::new(63), Some(i) if i.get() == 63 && i.mask() == 0x8000_0000_0000_0000)
    );
    assert!(BitIndex64::new(64).is_none());
};

fn valid_hamming_lengths(a: usize, b: usize) -> bool {
    a == b && u32::try_from(a).is_ok_and(|n| n <= u32::MAX / u8::BITS)
}

/// Count differing bits in two non-sensitive byte strings.
///
/// Reject unequal lengths and lengths above 536,870,911 bytes before
/// reading either slice. Otherwise use one pass and constant space.
#[must_use]
pub(crate) fn hamming(a: &[u8], b: &[u8]) -> Option<u32> {
    if !valid_hamming_lengths(a.len(), b.len()) {
        return None;
    }
    // Each pair contributes at most eight, so every partial sum fits in u32.
    Some(a.iter().zip(b).map(|(x, y)| (x ^ y).count_ones()).sum())
}

// Test the private length check without constructing half-gigabyte slices.
#[cfg(test)]
#[path = "../tests/internal/hamming.rs"]
mod hamming_tests;
