//! Chapter 016. Compare fragmented input and output against frozen answers.

use super::{Absorber, Reader};
use crate::tests::decode_hex;

type Check = Result<(), &'static str>;
type Start = fn() -> Absorber;
const VECTORS: &str = include_str!("../vectors/sha3-shake.txt");
const CASES: [(Start, usize); 2] = [(Absorber::shake128, 168), (Absorber::shake256, 136)];

fn check_inputs<const D: usize>(start: Start, name: &str, r: usize) -> Check {
    let mut rows = VECTORS.lines().filter_map(|line| line.strip_prefix(name));
    for n in [0, 1, r - 2, r - 1, r, r + 1, 2 * r - 1, 2 * r, 2 * r + 1] {
        let row = rows.next().ok_or("missing input vector")?;
        let (label, pair) = row.split_once(' ').ok_or("missing label")?;
        assert_eq!(label, if n == 2 * r + 1 { "long" } else { "short" });
        let (input, output) = pair.split_once(' ').ok_or("missing answer")?;
        let expected = decode_hex::<D>(output)?;
        let mut buffer = [0; 337];
        let message = buffer.get_mut(..n).ok_or("invalid test length")?;
        if n == 0 {
            assert_eq!(input, "-");
        } else {
            assert_eq!(input.len(), 2 * n);
            for (byte, hex) in message.iter_mut().zip(input.as_bytes().as_chunks::<2>().0) {
                let digits = core::str::from_utf8(hex).map_err(|_| "invalid hex digits")?;
                *byte = u8::from_str_radix(digits, 16).map_err(|_| "invalid input byte")?;
            }
        }

        for split in 0..=n {
            let (a, b) = message.split_at(split);
            let mut sponge = start();
            sponge.update(a);
            sponge.update(&[]);
            sponge.update(b);
            assert_eq!(sponge.position, n % r);
            let mut actual = [0; D];
            sponge.finalize().read(&mut actual);
            assert_eq!(actual, expected, "{name} n={n} split={split}");
        }
    }
    Ok(())
}

#[test]
fn fragmented_cavp_inputs() -> Check {
    check_inputs::<16>(Absorber::shake128, "SHAKE128 ", 168)?;
    check_inputs::<32>(Absorber::shake256, "SHAKE256 ", 136)
}

fn check_abc<const D: usize>(start: Start, prefix: &str) -> Check {
    let hex = VECTORS
        .lines()
        .find_map(|line| line.strip_prefix(prefix))
        .ok_or("missing abc")?;
    let expected = decode_hex::<D>(hex)?;
    for split in 0..=D {
        let mut sponge = start();
        sponge.update(b"a");
        sponge.update(b"b");
        sponge.update(b"c");
        let mut reader = sponge.finalize();
        let mut actual = [0; D];
        let (first, rest) = actual.split_at_mut(split);
        reader.read(first);
        reader.read(&mut []);
        reader.read(rest);
        assert_eq!(actual, expected, "{prefix} split={split}");
    }
    Ok(())
}

#[test]
fn every_output_split_matches_abc() -> Check {
    check_abc::<337>(Absorber::shake128, "SHAKE128 abc 616263 ")?;
    check_abc::<273>(Absorber::shake256, "SHAKE256 abc 616263 ")
}

#[test]
fn nist_message_bytewise() -> Check {
    let hex = include_str!("../vectors/shake256-1600.txt")
        .lines()
        .last()
        .ok_or("missing NIST answer")?;
    let expected = decode_hex::<512>(hex)?;
    let mut sponge = Absorber::shake256();
    for _ in 0..200 {
        sponge.update(&[0xa3]);
    }
    let mut reader = sponge.finalize();
    for byte in expected {
        let mut buf = [0xa5, !byte, 0x5a];
        reader.read(&mut buf[1..2]);
        assert_eq!(buf, [0xa5, byte, 0x5a]);
    }
    Ok(())
}

#[test]
fn empty_calls_preserve_state() -> Check {
    for (start, r) in CASES {
        let mut sponge = start();
        for n in [0, r - 1, 1, 7] {
            sponge.update([0x91; 168].get(..n).ok_or("bad input size")?);
            let before = (sponge.state, sponge.position);
            sponge.update(&[]);
            assert_eq!((sponge.state, sponge.position), before);
        }
        let mut reader = sponge.finalize();
        let first = reader.state;
        let mut block = [0; 168];
        for n in [0, r - 1, 1] {
            reader.read(block.get_mut(..n).ok_or("bad output size")?);
            let before = (reader.state, reader.position);
            reader.read(&mut []);
            assert_eq!((reader.state, reader.position), before);
        }
        // Even after exactly one rate, do not advance to the next state
        // until the caller asks for at least one more byte.
        assert_eq!(reader.position, r);
        assert_eq!(reader.state, first);
        reader.read(&mut [0]);
        assert_eq!(reader.position, 1);
        assert_ne!(reader.state, first);
    }
    Ok(())
}

#[test]
fn discard_resets_reader() {
    let discard: fn(Reader) = Reader::discard;
    for (start, _) in CASES {
        let mut reader = start().finalize();
        reader.read(&mut [0; 171]);
        assert_ne!(reader.state, [0; 25]);
        assert_ne!(reader.position, 0);
        reader.reset_for_discard();
        assert_eq!(reader.state, [0; 25]);
        assert_eq!(reader.position, 0);
        discard(reader);
    }
}
