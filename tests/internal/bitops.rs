//! Acceptance tests for Chapter 002, B01–B05.

use crate::bitops::BitIndex64;

#[test]
fn all_indices_round_trip() {
    for raw in 0..64 {
        assert_eq!(BitIndex64::new(raw).map(BitIndex64::get), Some(raw));
    }
}

#[test]
fn invalid_indices_are_rejected_without_truncation() {
    for raw in [64, 65, 127, 128, 255, 256, 65_536, 1 << 31, u32::MAX] {
        assert!(BitIndex64::new(raw).is_none(), "accepted index {raw}");
    }
}

#[test]
fn masks_partition_the_word() -> Result<(), &'static str> {
    let mut seen = 0_u64;
    for raw in 0..64 {
        let index = BitIndex64::new(raw).ok_or("rejected a valid index")?;
        let mask = index.mask();
        assert_eq!(mask.count_ones(), 1, "bit {raw}");
        assert_eq!(mask.trailing_zeros(), raw);
        assert_eq!(seen & mask, 0, "overlapping mask at bit {raw}");
        seen |= mask;
    }
    assert_eq!(seen, u64::MAX);
    Ok(())
}
