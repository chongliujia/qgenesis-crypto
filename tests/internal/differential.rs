//! Compare both implementations against frozen, independently produced answers.

use crate::bitops::BitIndex64;
use crate::math::{checked_mod_add, mod_norm};

// Reduce first and compare with the remaining distance to q. The addition
// branch is reached only when the sum fits strictly below q, even at u64::MAX.
fn add_reference(a: u64, b: u64, q: u64) -> u64 {
    let (x, y) = (a % q, b % q);
    let gap = q - y;
    if x >= gap { x - gap } else { x + y }
}

// Truncated division leaves a residual in (-q, q). The product cannot
// exceed |x| in magnitude, including for i64::MIN and q = 1.
fn norm_reference(x: i64, q: i64) -> i64 {
    let residual = x - (x / q) * q;
    if residual < 0 { residual + q } else { residual }
}

#[test]
fn modular_vectors() -> Result<(), &'static str> {
    let data = include_str!("../vectors/math.txt");
    assert_eq!(data.lines().count(), 7 * 1_004);
    for line in data.lines() {
        let mut fields = line.split_ascii_whitespace();
        let mut unsigned = || {
            fields
                .next()
                .and_then(|s| s.parse::<u64>().ok())
                .ok_or("invalid u64")
        };
        let (a, b, q, sum) = (unsigned()?, unsigned()?, unsigned()?, unsigned()?);
        let mut signed = || {
            fields
                .next()
                .and_then(|s| s.parse::<i64>().ok())
                .ok_or("invalid i64")
        };
        let (x, signed_q, norm) = (signed()?, signed()?, signed()?);
        assert!(fields.next().is_none() && q > 0 && signed_q > 0, "{line}");
        assert_eq!(add_reference(a, b, q), sum, "reference addition: {line}");
        assert_eq!(
            norm_reference(x, signed_q),
            norm,
            "reference normalization: {line}"
        );
        assert_eq!(checked_mod_add(a, b, q), Some(sum), "addition: {line}");
        assert_eq!(mod_norm(x, signed_q), Some(norm), "normalization: {line}");
    }
    Ok(())
}

#[test]
fn mask_vectors() -> Result<(), &'static str> {
    let data = include_str!("../vectors/masks.txt");
    assert_eq!(data.lines().count(), 64);
    let mut power = 1_u128;
    for (position, line) in (0_u32..64).zip(data.lines()) {
        let expected = line.parse::<u64>().map_err(|_| "invalid mask")?;
        let index = BitIndex64::new(position).ok_or("rejected a valid index")?;
        assert_eq!(power, u128::from(expected), "reference bit {position}");
        assert_eq!(index.mask(), expected, "bit {position}");
        power *= 2;
    }
    Ok(())
}
