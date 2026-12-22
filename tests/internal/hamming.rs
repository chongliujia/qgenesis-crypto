//! Chapter 003, H01–H03. No hash implementation is needed for these tests.

use super::{hamming, valid_hamming_lengths};

// Compare corresponding digits in base two, without XOR or population count.
fn bit_distance(mut a: u8, mut b: u8) -> u32 {
    let mut distance = 0;
    for _ in 0..8 {
        distance += u32::from(a % 2 != b % 2);
        a /= 2;
        b /= 2;
    }
    distance
}

#[test]
fn all_byte_pairs_match_bit_comparison() {
    for a in u8::MIN..=u8::MAX {
        for b in u8::MIN..=u8::MAX {
            assert_eq!(hamming(&[a], &[b]), Some(bit_distance(a, b)), "{a}, {b}");
        }
    }
}

#[test]
fn distances_accumulate_across_bytes() {
    assert_eq!(hamming(&[], &[]), Some(0));
    assert_eq!(hamming(b"abc", b"abc"), Some(0));
    assert_eq!(hamming(&[0x80, 0x01], &[0x01, 0x03]), Some(3));
    assert_eq!(hamming(&[0x55; 32], &[0xaa; 32]), Some(256));
}

#[test]
fn unequal_lengths_are_rejected() {
    assert_eq!(hamming(&[], &[0]), None);
    assert_eq!(hamming(b"ab", b"abc"), None);
    assert_eq!(hamming(b"abc", b"ab"), None);
}

#[test]
fn length_limit_prevents_overflow() {
    let max = 536_870_911;
    assert!(valid_hamming_lengths(max, max));
    assert!(!valid_hamming_lengths(max + 1, max + 1));
    assert!(!valid_hamming_lengths(usize::MAX, usize::MAX));
    // A narrowing cast to u32 before validation would turn this into zero.
    if let Ok(large) = usize::try_from(1_u64 << 32) {
        assert!(!valid_hamming_lengths(large, large));
    }
}

#[test]
fn chapter_digest_example() {
    // Raw OpenSSL 3.5.9 SHA3-256 outputs. See specs/003-hamming-distance.md.
    let abc = [
        0x3a, 0x98, 0x5d, 0xa7, 0x4f, 0xe2, 0x25, 0xb2, 0x04, 0x5c, 0x17, 0x2d, 0x6b, 0xd3, 0x90,
        0xbd, 0x85, 0x5f, 0x08, 0x6e, 0x3e, 0x9d, 0x52, 0x5b, 0x46, 0xbf, 0xe2, 0x45, 0x11, 0x43,
        0x15, 0x32,
    ];
    let abb = [
        0xc6, 0x24, 0x32, 0x2c, 0xc2, 0x11, 0x41, 0x48, 0x99, 0x3c, 0x0d, 0xa4, 0x0c, 0x5f, 0x12,
        0xaf, 0xfb, 0x8d, 0x2e, 0xcd, 0x61, 0x88, 0xa7, 0x70, 0x6b, 0x47, 0xea, 0x57, 0xfe, 0x34,
        0xa6, 0xf7,
    ];
    let reference: u32 = abc
        .iter()
        .zip(&abb)
        .map(|(&x, &y)| bit_distance(x, y))
        .sum();
    assert_eq!(reference, 135);
    assert_eq!(hamming(b"abc", b"abb"), Some(1));
    assert_eq!(hamming(&abc, &abb), Some(135));
    assert_eq!(hamming(&abb, &abc), Some(135));
}
