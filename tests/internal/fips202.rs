//! Chapter 005, S01–S04. Frozen NIST and OpenSSL answers for public data.

use super::sha3::{sha3_224, sha3_256, sha3_384, sha3_512};
use super::shake::{shake128, shake256};
use crate::tests::decode_hex;
use core::str::Lines;

type Result<T> = core::result::Result<T, &'static str>;
type Xof = fn(&[u8], &mut [u8]);
const VECTORS: &str = include_str!("../vectors/sha3-shake.txt");
// The largest input and output each cover two SHAKE128 blocks and one byte.
const MAX: usize = 2 * 168 + 1;

fn decode<'a>(field: &str, len: usize, buffer: &'a mut [u8; MAX]) -> Result<&'a [u8]> {
    let bytes = buffer.get_mut(..len).ok_or("oversized vector")?;
    if len == 0 {
        assert_eq!(field, "-");
        return Ok(bytes);
    }
    assert_eq!(field.len(), 2 * len);
    for (byte, pair) in bytes.iter_mut().zip(field.as_bytes().as_chunks::<2>().0) {
        let [value] = decode_hex(core::str::from_utf8(pair).map_err(|_| "invalid hex")?)?;
        *byte = value;
    }
    Ok(bytes)
}

fn check_case(
    rows: &mut Lines<'_>,
    name: &str,
    source: &str,
    input_len: usize,
    output_len: usize,
) -> Result<()> {
    let mut fields = rows.next().ok_or("missing vector")?.split(' ');
    assert_eq!(fields.next(), Some(name));
    assert_eq!(fields.next(), Some(source));
    let mut input = [0; MAX];
    let mut answer = [0; MAX];
    let msg = decode(fields.next().ok_or("missing input")?, input_len, &mut input)?;
    let expected = decode(
        fields.next().ok_or("missing output")?,
        output_len,
        &mut answer,
    )?;
    assert!(fields.next().is_none());
    let mut output = [0; MAX];
    let actual = output.get_mut(..output_len).ok_or("oversized output")?;
    match name {
        "SHA3_224" => actual.copy_from_slice(&sha3_224(msg)),
        "SHA3_256" => actual.copy_from_slice(&sha3_256(msg)),
        "SHA3_384" => actual.copy_from_slice(&sha3_384(msg)),
        "SHA3_512" => actual.copy_from_slice(&sha3_512(msg)),
        "SHAKE128" => shake128(msg, actual),
        "SHAKE256" => shake256(msg, actual),
        _ => return Err("unknown instance"),
    }
    assert_eq!(actual, expected, "{name} {source}, {input_len} bytes");
    Ok(())
}

#[test]
fn nist_byte_aligned_answers() -> Result<()> {
    let mut rows = VECTORS.lines();
    for (name, r, d) in [
        ("SHA3_224", 144, 28),
        ("SHA3_256", 136, 32),
        ("SHA3_384", 104, 48),
        ("SHA3_512", 72, 64),
        ("SHAKE128", 168, 16),
        ("SHAKE256", 136, 32),
    ] {
        for n in [0, 1, r - 2, r - 1, r, r + 1, 2 * r - 1, 2 * r, 2 * r + 1] {
            // SHA-3 ShortMsg stops at R. OpenSSL covers the gap to LongMsg.
            let source = if n == 2 * r + 1 {
                "long"
            } else if n > r && name.starts_with("SHA3_") {
                "prefix"
            } else {
                "short"
            };
            check_case(&mut rows, name, source, n, d)?;
        }
        if name == "SHAKE128" {
            check_case(&mut rows, name, "var0", 16, 16)?;
            check_case(&mut rows, name, "var1125", 16, 140)?;
        }
        if name == "SHAKE256" {
            check_case(&mut rows, name, "var0", 32, 2)?;
            check_case(&mut rows, name, "var1245", 32, 250)?;
        }
    }
    // The remaining three abc answers are exercised below.
    assert_eq!(rows.count(), 3);
    Ok(())
}

fn abc<const N: usize>(prefix: &str) -> Result<[u8; N]> {
    let hex = VECTORS
        .lines()
        .find_map(|row| row.strip_prefix(prefix))
        .ok_or("missing abc vector")?;
    decode_hex(hex)
}

fn check_prefixes(xof: Xof, r: usize, expected: &[u8]) -> Result<()> {
    assert_eq!(expected.len(), 2 * r + 1);
    for len in [0, 1, r - 1, r, r + 1, 2 * r, 2 * r + 1] {
        // Two different initial bytes detect unwritten positions even if one
        // sentinel happens to coincide with the corresponding answer byte.
        for sentinel in [0xa5, 0x5a] {
            let mut buffer = [sentinel; MAX + 2];
            let end = len + 1;
            let dest = buffer.get_mut(1..end).ok_or("invalid output length")?;
            xof(b"abc", dest);
            assert_eq!(
                dest,
                expected.get(..len).ok_or("short reference")?,
                "R={r}, d={len}"
            );
            assert_eq!(buffer.first(), Some(&sentinel));
            let after = buffer.get(end..).ok_or("missing sentinel")?;
            assert!(after.iter().all(|&byte| byte == sentinel));
        }
    }
    Ok(())
}

#[test]
fn shake_prefixes_and_output_bounds() -> Result<()> {
    check_prefixes(shake128, 168, &abc::<337>("SHAKE128 abc 616263 ")?)?;
    check_prefixes(shake256, 136, &abc::<273>("SHAKE256 abc 616263 ")?)
}

#[test]
fn abc_domain_separation() -> Result<()> {
    let mut output = [0; 32];
    shake256(b"abc", &mut output);
    let stream = abc::<273>("SHAKE256 abc 616263 ")?;
    assert_eq!(sha3_256(b"abc"), abc::<32>("SHA3_256 abc 616263 ")?);
    assert_eq!(Some(&output), stream.first_chunk::<32>());
    Ok(())
}
