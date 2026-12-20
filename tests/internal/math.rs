//! Acceptance tests for Chapter 001, M01–M03.

use crate::math::{checked_mod_add, mod_norm};

#[test]
fn invalid_moduli_are_rejected() {
    assert_eq!(checked_mod_add(3, 7, 0), None);
    assert_eq!(checked_mod_add(u64::MAX, u64::MAX, 0), None);
    for q in [0, -1, -17, i64::MIN] {
        assert_eq!(mod_norm(i64::MIN, q), None);
        assert_eq!(mod_norm(3, q), None);
    }
}

#[test]
fn modulus_one_has_only_zero() {
    assert_eq!(checked_mod_add(u64::MAX, u64::MAX, 1), Some(0));
    assert_eq!(mod_norm(i64::MIN, 1), Some(0));
    assert_eq!(mod_norm(i64::MAX, 1), Some(0));
}

#[test]
fn addition_reduces_the_full_sum() {
    assert_eq!(checked_mod_add(17, 9, 5), Some(1));
    assert_eq!(checked_mod_add(3, 4, 7), Some(0));
    assert_eq!(checked_mod_add(20, 14, 9), Some(7));
    let max = u64::MAX;
    assert_eq!(checked_mod_add(max, max, max), Some(0));
    assert_eq!(checked_mod_add(max - 1, max - 1, max), Some(max - 2));
    assert_eq!(checked_mod_add(max, 1, max), Some(1));
}

#[test]
fn signed_remainders_are_canonical() {
    assert_eq!(mod_norm(-3, 17), Some(14));
    assert_eq!(mod_norm(-18, 17), Some(16));
    assert_eq!(mod_norm(-17, 17), Some(0));
    assert_eq!(mod_norm(i64::MIN, i64::MAX), Some(i64::MAX - 1));
    assert_eq!(mod_norm(i64::MAX, i64::MAX), Some(0));
}

#[test]
fn small_domain_respects_congruence_and_range() {
    for q in 1..=31 {
        for a in 0..=63 {
            for b in 0..=63 {
                let sum = checked_mod_add(a, b, q);
                assert!(sum.is_some_and(|r| r < q && (a + b - r).is_multiple_of(q)));
                assert_eq!(sum, checked_mod_add(b, a, q));
            }
        }
    }
    for q in 1..=31 {
        for a in -63..=63 {
            let norm = mod_norm(a, q);
            assert!(norm.is_some_and(|r| (0..q).contains(&r) && (a - r) % q == 0));
            assert_eq!(norm, mod_norm(a + q, q));
        }
    }
}
