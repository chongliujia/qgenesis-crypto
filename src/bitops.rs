//! Bit positions in a 64-bit word, for non-sensitive indices only.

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
