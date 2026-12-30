//! L01–L04. Expected byte counts are independent of the library's layout code.

use super::{Shape, SlhDsa};

type Check = Result<(), &'static str>;

// FIPS 205 Table 2 and hand calculations in the Chapter 012 specification.
// Public key, signature, FORS, number of layers, WOTS+ and auth bytes per layer.
const CASES: [(Shape, [usize; 6]); 6] = [
    (Shape::S128, [32, 7_856, 2_912, 7, 560, 144]),
    (Shape::F128, [32, 17_088, 3_696, 22, 560, 48]),
    (Shape::S192, [48, 16_224, 6_120, 7, 1_224, 216]),
    (Shape::F192, [48, 35_664, 7_128, 22, 1_224, 72]),
    (Shape::S256, [64, 29_792, 10_560, 8, 2_144, 256]),
    (Shape::F256, [64, 49_856, 11_200, 17, 2_144, 128]),
];

fn cases() -> impl Iterator<Item = (SlhDsa, [usize; 6])> {
    CASES
        .into_iter()
        .flat_map(|(shape, sizes)| [(SlhDsa::Sha2(shape), sizes), (SlhDsa::Shake(shape), sizes)])
}

// Comparing slice pointers checks both the exact borrowed offset and length,
// even if two ranges have identical contents.
fn take(remaining: &mut &[u8], expected: usize, actual: &[u8]) -> Check {
    let (part, tail) = remaining.split_at_checked(expected).ok_or("short input")?;
    assert!(core::ptr::eq(part, actual));
    *remaining = tail;
    Ok(())
}

#[test]
fn all_public_key_layouts() -> Check {
    let bytes: [u8; 64] = core::array::from_fn(|i| u8::from(i % 3 == 0));
    for (set, [pk, ..]) in cases() {
        let mut input = bytes.get(..pk).ok_or("public key size")?;
        let key = set.decode_public_key(input).ok_or("rejected public key")?;
        assert_eq!(key.parameter_set(), set);
        take(&mut input, pk / 2, key.seed())?;
        take(&mut input, pk / 2, key.root())?;
        assert!(input.is_empty());
    }
    Ok(())
}

#[test]
fn all_signature_layouts() -> Check {
    // Length checks impose no restrictions on the contents of these fields.
    let zeros = [0; 49_856];
    let mut count = 0;
    for (set, [pk, sig, fors, layers, wots, auth]) in cases() {
        let mut input = zeros.get(..sig).ok_or("signature size")?;
        let signature = set.decode_signature(input).ok_or("rejected signature")?;
        assert_eq!(signature.parameter_set(), set);
        take(&mut input, pk / 2, signature.randomizer())?;
        take(&mut input, fors, signature.fors())?;
        for i in 0..layers {
            let layer = signature.layer(i).ok_or("missing layer")?;
            take(&mut input, wots, layer.wots())?;
            take(&mut input, auth, layer.auth())?;
        }
        assert!(input.is_empty());
        count += 1;
    }
    assert_eq!(count, 12);
    Ok(())
}

#[test]
fn invalid_lengths_and_layers() -> Check {
    let input = [0xa5; 49_857];
    for (set, [pk, sig, _, layers, ..]) in cases() {
        for n in 0..=65 {
            let key = set.decode_public_key(input.get(..n).ok_or("public key size")?);
            assert_eq!(key.is_some(), n == pk, "{set:?} public key, n={n}");
        }
        for n in 0..=input.len() {
            let decoded = set.decode_signature(input.get(..n).ok_or("signature size")?);
            assert_eq!(decoded.is_some(), n == sig, "{set:?} signature, n={n}");
            if let Some(signature) = decoded {
                assert!(signature.layer(layers).is_none());
                assert!(signature.layer(usize::MAX).is_none());
            }
        }
    }
    Ok(())
}

#[test]
fn chapter_128s_and_128f_offsets() -> Check {
    let mut bytes = [0; 17_088];
    for (dst, src) in bytes.iter_mut().zip((0_u8..=255).cycle()) {
        *dst = src;
    }
    let small = SlhDsa::Shake(Shape::S128)
        .decode_signature(&bytes[..7_856])
        .ok_or("128s signature")?;
    let first = small.layer(0).ok_or("128s bottom")?;
    assert_eq!(small.randomizer(), &bytes[..16]);
    assert_eq!(small.fors(), &bytes[16..2_928]);
    assert_eq!(first.wots(), &bytes[2_928..3_488]);
    assert_eq!(first.auth(), &bytes[3_488..3_632]);
    assert_eq!(
        small.layer(6).ok_or("128s top")?.auth(),
        &bytes[7_712..7_856]
    );

    let fast = SlhDsa::Shake(Shape::F128)
        .decode_signature(&bytes)
        .ok_or("128f signature")?;
    let first = fast.layer(0).ok_or("128f bottom")?;
    assert_eq!(fast.randomizer(), &bytes[..16]);
    assert_eq!(fast.fors(), &bytes[16..3_712]);
    assert_eq!(first.wots(), &bytes[3_712..4_272]);
    assert_eq!(first.auth(), &bytes[4_272..4_320]);
    assert_eq!(fast.layer(21).ok_or("128f top")?.auth(), &bytes[17_040..]);
    Ok(())
}
