//! Modular arithmetic for non-sensitive inputs. Timing may depend on operands.

use core::num::NonZeroU128;

/// Returns the canonical residue of the full sum of `a` and `b` modulo `q`.
///
/// Returns `None` only for a zero modulus. Neither operand needs prior
/// reduction. Uses fixed-width arithmetic without heap allocation.
#[must_use]
pub(crate) fn checked_mod_add(a: u64, b: u64, q: u64) -> Option<u64> {
    let modulus = NonZeroU128::new(u128::from(q))?;
    // The sum needs at most 65 bits. Its residue is strictly below q <= u64::MAX.
    let sum = u128::from(a) + u128::from(b);
    u64::try_from(sum % modulus).ok()
}

/// Returns the unique residue of `a` in `0..q`, or `None` when `q <= 0`.
///
/// Accepts the entire signed input range and uses no heap allocation.
#[must_use]
pub(crate) fn mod_norm(a: i64, q: i64) -> Option<i64> {
    if q <= 0 {
        return None;
    }
    // Positive q rules out both division by zero and i64::MIN % -1.
    Some(a.rem_euclid(q))
}
