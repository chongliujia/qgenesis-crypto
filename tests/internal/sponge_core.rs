//! S01–S04. Compare absorption, permutation boundaries and output separately.

use super::{Instance, keccak};
use crate::hash::{
    sha3::sha3_256,
    shake::{shake128, shake256},
};
use crate::tests::decode_hex;

type Check = Result<(), &'static str>;

// Independent byte rates and transmission-order domain bits from FIPS 202 §6.
const CASES: [(Instance, usize, &[u8]); 6] = [
    (Instance::Sha3_224, 144, &[0, 1]),
    (Instance::Sha3_256, 136, &[0, 1]),
    (Instance::Sha3_384, 104, &[0, 1]),
    (Instance::Sha3_512, 72, &[0, 1]),
    (Instance::Shake128, 168, &[1; 4]),
    (Instance::Shake256, 136, &[1; 4]),
];

fn bytes(state: &[u64; 25]) -> [u8; 200] {
    let mut out = [0; 200];
    for (dest, value) in out
        .iter_mut()
        .zip(state.iter().flat_map(|x| x.to_le_bytes()))
    {
        *dest = value;
    }
    out
}

#[test]
fn every_tail_matches_bit_padding() -> Check {
    let mut message = [0; 168];
    for (dest, src) in message.iter_mut().zip(1_u8..) {
        *dest = src;
    }
    // A nonzero previous state distinguishes XOR from assignment, including
    // in unused lanes and in the last byte when both padding bits land there.
    let initial = [0x0123_4567_89ab_cdef; 25];
    for (instance, rate, domain) in CASES {
        for n in 0..=rate {
            let block = message.get(..n).ok_or("bad input length")?;
            let mut expected = bytes(&initial);
            for (dest, src) in expected.iter_mut().zip(block) {
                *dest ^= src;
            }
            if n < rate {
                // Append the domain then pad10*1, bit by bit. All intermediate
                // padding zeros leave their original state bits unchanged.
                let zeros = (rate - n) * 8 - domain.len() - 2;
                let bits = domain
                    .iter()
                    .copied()
                    .chain([1])
                    .chain(core::iter::repeat_n(0, zeros))
                    .chain([1]);
                for (bit, value) in (8 * n..).zip(bits) {
                    *expected.get_mut(bit / 8).ok_or("padding outside state")? ^=
                        value << (bit % 8);
                }
            }
            let mut state = initial;
            instance.absorb(&mut state, block);
            assert_eq!(bytes(&state), expected, "R={rate} n={n} domain={domain:?}");
        }
    }
    Ok(())
}

#[test]
fn exact_permutation_counts() -> Check {
    let message = [0xa3; 337];
    let mut buffer = [0; 337];
    for (instance, r, _) in CASES {
        let inputs = [0, 1, r - 2, r - 1, r, r + 1, 2 * r - 1, 2 * r, 2 * r + 1];
        for n in inputs {
            let input = message.get(..n).ok_or("bad input length")?;
            for d in [0, 1, r - 1, r, r + 1, 2 * r, 2 * r + 1] {
                let output = buffer.get_mut(..d).ok_or("bad output length")?;
                let mut count = 0;
                instance.run(input, output, |_| count += 1);
                let expected = n / r + 1 + d.saturating_sub(1) / r;
                assert_eq!(count, expected, "R={r} n={n} d={d}");
            }
        }
    }
    Ok(())
}

#[test]
fn nist_full_sponge_trace() -> Check {
    let mut lines = include_str!("../vectors/shake256-1600.txt").lines();
    let mut trace = [([0; 200], [0; 200]); 5];
    for (before, after) in &mut trace {
        let record = lines.next().ok_or("missing transition")?;
        let (a, b) = record.split_once(' ').ok_or("missing state")?;
        *before = decode_hex(a)?;
        *after = decode_hex(b)?;
    }
    let expected = decode_hex::<512>(lines.next().ok_or("missing output")?)?;
    assert!(lines.next().is_none());

    let mut output = [0; 512];
    let mut records = trace.iter();
    Instance::Shake256.run(&[0xa3; 200], &mut output, |state| {
        let before = bytes(state);
        keccak::permute(state);
        assert_eq!(records.next(), Some(&(before, bytes(state))));
    });
    assert!(records.next().is_none());
    assert_eq!(output, expected);
    Ok(())
}

#[test]
fn published_digest_and_squeeze_examples() -> Check {
    // First four bytes shown in Chapter 005. The last two inputs have one
    // binary zero and two ASCII zeros, respectively.
    for (msg, prefix) in [
        (b"".as_slice(), [0xa7, 0xff, 0xc6, 0xf8]),
        (b"\0", [0x5d, 0x53, 0x46, 0x9f]),
        (b"00", [0x2e, 0x16, 0xaa, 0xb4]),
    ] {
        assert_eq!(sha3_256(msg).first_chunk(), Some(&prefix));
    }
    let flips = include_str!("../vectors/hamming.txt");
    assert_eq!(flips.lines().count(), 24);
    for row in flips.lines() {
        let mut fields = row.split(' ');
        let input = decode_hex::<3>(fields.next().ok_or("missing input")?)?;
        let digest = decode_hex::<32>(fields.next().ok_or("missing digest")?)?;
        assert_eq!(sha3_256(&input), digest);
    }

    let mut stream = [0; 137];
    shake256(b"abc", &mut stream);
    assert_eq!(
        [stream[0], stream[99], stream[100], stream[135], stream[136]],
        [0x48, 0xd9, 0x12, 0x29, 0xcf]
    );
    let mut restarted = [0; 37];
    shake256(b"abc", &mut restarted);
    assert_eq!(stream.first_chunk(), Some(&restarted));
    Ok(())
}

#[test]
fn same_message_different_rate_boundaries() {
    let mut stream = [0; 169];
    shake256(b"abc", &mut stream);
    assert_eq!(&stream[134..138], &[0xcc, 0x29, 0xcf, 0x0e]);
    assert_eq!(&stream[166..], &[0x1a, 0xda, 0x94]);
    shake128(b"abc", &mut stream);
    assert_eq!(&stream[134..138], &[0x9f, 0xf7, 0xf5, 0x73]);
    assert_eq!(&stream[166..], &[0x58, 0x4e, 0x6a]);
}
