//! Chapter 025, P01–P03. Replay public answers through the crate-local candidate.

extern crate std;

use crate::{sha3::sha3_256, tests::decode_hex};
use std::{sync::Barrier, thread};

type Check<T> = Result<T, &'static str>;
const VECTORS: &str = include_str!("../vectors/sha3-256-interop.txt");
const MAX: usize = 273 + 137 * 99;

#[test]
fn typed_call_example() -> Check<()> {
    // Frozen row 238 is exactly three bytes, with no trailing newline.
    let digest: fn(&[u8]) -> [u8; 32] = sha3_256;
    let expected = decode_hex("3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532")?;
    assert_eq!(digest(b"abc"), expected);
    Ok(())
}

#[test]
fn borrowed_subslices() -> Check<()> {
    let mut original = [0; MAX];
    let mut packet = [0; MAX + 8 + 1];
    for (index, line) in rows(VECTORS)?.enumerate() {
        let (message, expected) = record(line, &mut original)?;
        for offset in 1..=8 {
            // Both outer slices are nonempty, even for the longest message.
            let (prefix, rest) = packet.split_at_mut(offset);
            let (body, suffix) = rest.split_at_mut(message.len());
            prefix.fill(0xa5);
            body.copy_from_slice(message);
            suffix.fill(0x5a);
            assert_eq!(
                sha3_256(body),
                expected,
                "row {}, offset {offset}",
                index + 1
            );
            assert_eq!(body, message);
            assert!(prefix.iter().all(|&b| b == 0xa5));
            assert!(suffix.iter().all(|&b| b == 0x5a));
        }
    }
    Ok(())
}

fn rows(text: &str) -> Check<core::str::Split<'_, char>> {
    let rows = text
        .strip_suffix('\n')
        .ok_or("missing final LF")?
        .split('\n');
    if rows.clone().count() != 241 {
        return Err("wrong record count");
    }
    Ok(rows)
}

fn record<'a>(line: &str, storage: &'a mut [u8]) -> Check<(&'a [u8], [u8; 32])> {
    let mut fields = line.split(' ');
    let size = fields.next().ok_or("missing length")?;
    let input = fields.next().ok_or("missing input")?;
    let digest = fields.next().ok_or("missing digest")?;
    if fields.next().is_some() || line.bytes().any(|b| b.is_ascii_uppercase()) {
        return Err("noncanonical record");
    }
    if !size.bytes().all(|b| b.is_ascii_digit()) || (size.starts_with('0') && size != "0") {
        return Err("noncanonical length");
    }
    let n = size.parse::<usize>().map_err(|_| "invalid length")?;
    let msg = storage.get_mut(..n).ok_or("oversized input")?;
    if n == 0 {
        if input != "-" {
            return Err("invalid empty message");
        }
    } else {
        let (pairs, tail) = input.as_bytes().as_chunks::<2>();
        if !tail.is_empty() || pairs.len() != n {
            return Err("wrong message length");
        }
        for (byte, pair) in msg.iter_mut().zip(pairs) {
            let [value] = decode_hex(core::str::from_utf8(pair).map_err(|_| "invalid hex")?)?;
            *byte = value;
        }
    }
    Ok((msg, decode_hex(digest)?))
}

#[test]
fn all_candidate_answers() -> Check<()> {
    let lengths = (0..=136)
        .chain((0..100).map(|i| 273 + 137 * i))
        .chain([3, 137, 271, 272]);
    let mut storage = [0; MAX];
    let mut count = 0;
    for (line, n) in rows(VECTORS)?.zip(lengths) {
        let (msg, expected) = record(line, &mut storage)?;
        count += 1;
        assert_eq!(msg.len(), n, "row {count}");
        match count {
            20 => assert_eq!(msg.get(14), Some(&0)),
            238 => assert_eq!(msg, b"abc"),
            239..=241 => assert!(msg.iter().copied().eq((0u8..=255).cycle().take(n))),
            _ => {}
        }
        assert_eq!(sha3_256(msg), expected, "row {count}, {n} bytes");
    }
    assert_eq!(count, 241);
    Ok(())
}

#[test]
fn rejects_invalid_records() -> Check<()> {
    let mut storage = [0; MAX];
    let digest = "ab".repeat(32);
    let valid = std::format!("1 00 {digest}");
    assert_eq!(record(&valid, &mut storage)?, (&[0][..], [0xab; 32]));
    assert!(record(&valid, &mut []).is_err());
    for fields in [
        "0 00",
        "1 -",
        "01 00",
        "+1 00",
        " 00",
        "1  00",
        "1 00 ",
        "1 0A",
        "1 gg",
        "1 000",
        "2 00",
        "18446744073709551616 00",
    ] {
        assert!(record(&std::format!("{fields} {digest}"), &mut storage).is_err());
    }
    for bad in [
        std::format!("1 00 {}", digest.to_ascii_uppercase()),
        std::format!("1 00 {}", "gg".repeat(32)),
        std::format!("1 00 {}", "ab".repeat(31)),
        std::format!("{valid}ab"),
        std::format!("{valid} extra"),
        std::format!("{valid}\r"),
    ] {
        assert!(record(&bad, &mut storage).is_err());
    }
    assert!(record("1 00", &mut storage).is_err());
    assert!(rows(&std::format!("{valid}\n").repeat(240)).is_err());
    assert!(rows(&std::format!("{valid}\n").repeat(242)).is_err());
    assert!(rows(VECTORS.trim_end_matches('\n')).is_err());
    Ok(())
}

#[test]
fn repeated_and_concurrent_calls() -> Check<()> {
    let cases = [
        (1, 0),
        (20, 19),
        (136, 135),
        (137, 136),
        (239, 137),
        (240, 271),
        (241, 272),
        (138, 273),
    ];
    let records = rows(VECTORS)?;
    for (row, n) in cases {
        let line = records
            .clone()
            .nth(row - 1)
            .ok_or("missing boundary case")?;
        let mut storage = [0; 273];
        let (msg, expected) = record(line, &mut storage)?;
        assert_eq!(msg.len(), n);
        let before = msg.to_vec();
        let start = Barrier::new(2);
        let replay = || {
            start.wait();
            for _ in 0..4 {
                assert_eq!(sha3_256(msg), expected, "row {row}");
                assert_eq!(msg, before, "input changed at row {row}");
            }
        };
        thread::scope(|scope| {
            scope.spawn(replay);
            replay();
        });
    }
    Ok(())
}
