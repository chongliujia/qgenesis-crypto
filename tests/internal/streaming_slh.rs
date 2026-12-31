//! S79.1–3. Pure verification consumes the original public message in order.

use super::{Verification, acvp};
use crate::slh::Shape::{F128, F192, F256, S128, S192, S256};
use crate::slh::SlhDsa::{self, Sha2, Shake};
use crate::tests::decode_hex;

type Check<T = ()> = Result<T, &'static str>;

fn decode<'a>(source: &str, scratch: &'a mut [u8]) -> Check<&'a [u8]> {
    let (pairs, rest) = source.as_bytes().as_chunks::<2>();
    if pairs.is_empty() || !rest.is_empty() {
        return Err("missing or incomplete octet");
    }
    let bytes = scratch.get_mut(..pairs.len()).ok_or("field too large")?;
    for (pair, dst) in pairs.iter().zip(bytes.iter_mut()) {
        let [byte] = decode_hex(core::str::from_utf8(pair).map_err(|_| "hex")?)?;
        *dst = byte;
    }
    Ok(bytes)
}

fn begin<'a>(set: SlhDsa, pk: &'a [u8], ctx: &[u8], sig: &'a [u8]) -> Check<Verification<'a>> {
    set.start_verify(pk, ctx, sig)
        .map_err(|_| "prefix failed")?
        .ok_or("layout rejected")
}

fn check_answer(set: SlhDsa, row: &str, expected: bool, stride: usize) -> Check {
    let mut pk = [0; 64];
    let mut sig = [0; 49_856];
    let mut fields = row.split(' ');
    let id = fields.nth(2).ok_or("tcId")?;
    for _ in 0..2 {
        assert_eq!(fields.next().ok_or("answer")?.parse::<bool>(), Ok(expected));
    }
    let ctx = fields.next().ok_or("ctx")?;
    let key = decode(fields.next().ok_or("pk")?, &mut pk)?;
    let signature = decode(fields.next().ok_or("sig")?, &mut sig)?;
    let mut state = {
        let mut context = [0; 255];
        let ctx = if ctx == "-" {
            &[]
        } else {
            decode(ctx, &mut context)?
        };
        begin(set, key, ctx, signature)?
    };
    let message = fields.next().ok_or("message")?;
    assert!(fields.next().is_none());
    assert_eq!(state.update(&[]), Ok(()));
    for part in message.as_bytes().chunks(2 * stride) {
        let mut temp = [0; 137];
        let hex = core::str::from_utf8(part).map_err(|_| "hex")?;
        assert_eq!(state.update(decode(hex, &mut temp)?), Ok(()));
        assert_eq!(state.update(&[]), Ok(()));
    }
    assert_eq!(state.finish(), Ok(expected), "tcId {id}");
    Ok(())
}

#[test]
fn fragmented_acvp_answers() -> Check {
    let mut rows = include_str!("../vectors/slh-verify.txt").lines();
    // S18.5 independently pins the name and case IDs in each row.
    for shapes in [[F128, F192, F256], [S128, S192, S256]] {
        for family in [Sha2, Shake] {
            for shape in shapes {
                let set = family(shape);
                check_answer(set, rows.next().ok_or("missing valid vector")?, true, 1)?;
                check_answer(
                    set,
                    rows.next().ok_or("missing invalid vector")?,
                    false,
                    137,
                )?;
            }
        }
    }
    assert!(rows.next().is_none());
    Ok(())
}

// OpenSSL 3.5.9, with the independent input recipe in S79.3.
fn checkpoint<const M: usize>(set: SlhDsa, sig_len: usize, len: usize, answer: &str) -> Check {
    let n = set.node_bytes();
    let mut pk = [0x33; 64];
    pk.get_mut(..n).ok_or("seed")?.fill(0x22);
    let key = pk.get(..2 * n).ok_or("key")?;
    let sig = [0x11; 35_664];
    let signature = sig.get(..sig_len).ok_or("signature")?;
    let expected = decode_hex::<M>(answer)?;
    let bytes = [0x55; 85];
    let message = bytes.get(..len).ok_or("message")?;
    for cut in 0..=len {
        let mut state = begin(set, key, &[0x44], signature)?;
        let (a, b) = message.split_at(cut);
        for part in [a, &[], b] {
            assert_eq!(state.update(part), Ok(()));
        }
        let mut out = [0; M];
        state
            .hash
            .finish(state.sig.randomizer(), state.key.seed(), &mut out)
            .map_err(|_| "Hmsg")?;
        assert_eq!(out, expected, "{set:?}, length {len}, cut {cut}");
    }
    Ok(())
}

#[test]
fn prefix_and_padding_boundaries() -> Check {
    // SHA-256 total bytes 55, 56, 64. The MGF1 output needs two counters.
    for (len, expected) in [
        (
            4,
            "42cfa35b1d29b98544b787dedff3ecd3776f1e9dc7ec66ed9893f53e6b38be1e76ba",
        ),
        (
            5,
            "6247dcbff1ae7cbee65bb4f440de17b45d0253da565c8af6887321b70a04c49ac5a2",
        ),
        (
            13,
            "a5f2fb964953d00bec856cad81bb80196d55edde87ff8c331a2a67c91703161c4884",
        ),
    ] {
        checkpoint::<34>(Sha2(F128), 17_088, len, expected)?;
    }
    // SHA-512 total bytes 111, 112, 128.
    for (len, expected) in [
        (
            36,
            "9b602e0b1b204d009d6346cd4afcf836a3949b093014b0c467da2f66ecac8f314c715112883c46",
        ),
        (
            37,
            "19ff153039e016c846dbe58c5521df0b307573e2813ffb923b4032c2b9c252a4a3a287f0b246ba",
        ),
        (
            53,
            "b6413a41eabe5ecae29c61102d685436ef7591923bc615474168f2a0f59cdd8c6a4688b25f36f1",
        ),
    ] {
        checkpoint::<39>(Sha2(S192), 16_224, len, expected)?;
    }
    // Empty message, then SHAKE256 total bytes 135 and 136.
    for (len, expected) in [
        (
            0,
            "462603a3d5cd3b19bced263b7a4276486ffeedd3657cdb581da5bd14ae35",
        ),
        (
            84,
            "679eac732fd3c564b4444dcf62b4f987a0b9847fb4694e146b3ccb3fc09d",
        ),
        (
            85,
            "a0e16a219bf9464f0a319ada0823c9341f382ea329d5179c0b394533c8f6",
        ),
    ] {
        checkpoint::<30>(Shake(S128), 7_856, len, expected)?;
    }
    Ok(())
}

#[test]
fn invalid_layouts_and_context() -> Check {
    let set = Shake(S128);
    let v = acvp::shake128s()?;
    for (pk, ctx, sig) in [
        (&[0; 31][..], v.ctx(), &v.sig[..]),
        (&[0; 33], v.ctx(), &v.sig),
        (&v.pk, &[0; 256], &v.sig),
        (&v.pk, v.ctx(), &[0; 7_855]),
        (&v.pk, v.ctx(), &[0; 7_857]),
    ] {
        assert!(matches!(set.start_verify(pk, ctx, sig), Ok(None)));
    }
    let empty = begin(set, &v.pk, v.ctx(), &v.sig)?;
    assert_eq!(empty.finish(), Ok(false));
    let mut wrong_context = begin(set, &v.pk, &[0; 255], &v.sig)?;
    assert_eq!(wrong_context.update(v.message()), Ok(()));
    assert_eq!(wrong_context.finish(), Ok(false));
    Ok(())
}
