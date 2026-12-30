//! Chapters 021–022. Only public components of external exchanges.

use super::matrix::{MlKem, SampleError};
use crate::{poly::Poly3329, tests::decode_hex};

type Check<T = ()> = Result<T, &'static str>;
const CASES: &str = include_str!("../vectors/mlkem-exchange.txt");

// A different implementation of Algorithm 7. Take 12-bit fields in sequence
// from an independent SHAKE128 stream rather than splitting triples of bytes.
fn sample(stream: &[u8; 840]) -> Check<[i64; 256]> {
    let mut bits = stream
        .iter()
        .flat_map(|&b| (0..8).map(move |i| (b >> i) & 1));
    let mut result = [0; 256];
    for slot in &mut result {
        loop {
            let mut value = 0;
            for i in 0..12 {
                value += i64::from(bits.next().ok_or("short XOF stream")?) << i;
            }
            if value < 3329 {
                *slot = value;
                break;
            }
        }
    }
    Ok(result)
}

fn roundtrip<const K: usize, const C: usize>(set: MlKem, bytes: &[u8; C]) -> Check {
    let view = set.decode_ciphertext(bytes).ok_or("invalid length")?;
    let mut u = [const { Poly3329([0; 256]) }; K];
    for (i, row) in u.iter_mut().enumerate() {
        *row = view.u(i).and_then(|p| p.decompress()).ok_or("bad u")?;
    }
    let v = view.v().decompress().ok_or("bad v")?;
    let mut out = [0xa5; C];
    set.encode_ciphertext(&u, &v, &mut out).ok_or("encoding")?;
    assert_eq!(&out, bytes);
    Ok(())
}

fn exchange<const K: usize, const E: usize, const C: usize>(
    set: MlKem,
    label: &str,
    line: Option<&str>,
) -> Check {
    let mut fields = line.ok_or("missing exchange")?.split(' ');
    assert_eq!(fields.next(), Some(label));
    let ek = decode_hex::<E>(fields.next().ok_or("missing key")?)?;
    let hash = decode_hex::<32>(fields.next().ok_or("missing hash")?)?;
    let mut ct = decode_hex::<C>(fields.next().ok_or("missing ciphertext")?)?;
    let xof = decode_hex::<840>(fields.next().ok_or("missing XOF")?)?;
    assert_eq!(fields.next(), None);

    let prepared = set.prepare_encapsulation(&ek).ok_or("public key")?;
    assert_eq!(prepared.hash(), &hash);
    let entry = prepared.transposed(0, 1).map_err(|_| "transpose")?;
    assert_eq!(entry.0, sample(&xof)?);
    for invalid in [K, usize::MAX] {
        assert!(matches!(
            prepared.transposed(0, invalid),
            Err(SampleError::Index)
        ));
        assert!(matches!(
            prepared.transposed(invalid, 0),
            Err(SampleError::Index)
        ));
    }
    roundtrip::<K, C>(set, &ct)?;
    *ct.first_mut().ok_or("empty ciphertext")? ^= 1;
    roundtrip::<K, C>(set, &ct)
}

#[test]
fn external_public_exchanges() -> Check {
    let mut rows = CASES.lines();
    exchange::<2, 800, 768>(MlKem::Kem512, "512", rows.next())?;
    exchange::<3, 1184, 1088>(MlKem::Kem768, "768", rows.next())?;
    exchange::<4, 1568, 1568>(MlKem::Kem1024, "1024", rows.next())?;
    assert_eq!(rows.next(), None);
    Ok(())
}

#[test]
fn rejects_invalid_keys_before_use() -> Check {
    for (set, len) in [
        (MlKem::Kem512, 800),
        (MlKem::Kem768, 1184),
        (MlKem::Kem1024, 1568),
    ] {
        let mut input = [0; 1569];
        for size in [0, len - 1, len + 1] {
            assert!(
                set.prepare_encapsulation(input.get(..size).ok_or("size")?)
                    .is_none()
            );
        }
        let ek = input.get_mut(..len).ok_or("key length")?;
        // The very last coefficient changes from 3328 to 3329.
        for (mid, accepted) in [(0, true), (0x10, false)] {
            let (packed, _) = ek.split_last_chunk_mut::<32>().ok_or("seed")?;
            *packed.last_chunk_mut::<3>().ok_or("last pair")? = [0, mid, 0xd0];
            assert_eq!(set.prepare_encapsulation(ek).is_some(), accepted);
        }
    }
    Ok(())
}

const LAYOUTS: [(MlKem, usize, usize, usize, usize); 3] = [
    (MlKem::Kem512, 2, 10, 4, 768),
    (MlKem::Kem768, 3, 10, 4, 1088),
    (MlKem::Kem1024, 4, 11, 5, 1568),
];

#[test]
fn independent_ciphertext_encoding() -> Check {
    for (set, k, du, dv, size) in LAYOUTS {
        let mut polys = [const { Poly3329([0; 256]) }; 5];
        let mut expected = [0_u8; 1568];
        let mut bit = 0;
        for (row, poly) in polys.iter_mut().take(k + 1).enumerate() {
            let width = if row == k { dv } else { du };
            let scale = 1_i64 << width;
            let offset = 463 * i64::try_from(row).map_err(|_| "row")?;
            for (i, x) in (0_i64..).zip(&mut poly.0) {
                *x = match i {
                    0 => 3328,
                    1 => 0,
                    2 => 1664,
                    3 => 1665,
                    _ => (offset + i * 71) % 3329,
                };
                let scaled = *x * scale;
                let mut code = (scaled / 3329 + i64::from(2 * (scaled % 3329) >= 3329)) % scale;
                for _ in 0..width {
                    if code % 2 != 0 {
                        *expected.get_mut(bit / 8).ok_or("offset")? |= 1 << (bit % 8);
                    }
                    code /= 2;
                    bit += 1;
                }
            }
        }
        assert_eq!(bit, size * 8);
        let (u, rest) = polys.split_at(k);
        let v = rest.first().ok_or("v")?;
        let mut out = [0xa5; 1568];
        let bytes = out.get_mut(..size).ok_or("length")?;
        set.encode_ciphertext(u, v, bytes).ok_or("encoding")?;
        assert_eq!(Some(&*bytes), expected.get(..size));
    }
    Ok(())
}

#[test]
fn invalid_dimensions_preserve_output() -> Check {
    for (set, k, _, _, size) in LAYOUTS {
        let rows = [const { Poly3329([0; 256]) }; 5];
        let mut v = Poly3329([0; 256]);
        let mut out = [0x5a; 1569];
        for (count, length) in [
            (0, size),
            (k - 1, size),
            (k + 1, size),
            (k, 0),
            (k, size - 1),
            (k, size + 1),
        ] {
            let u = rows.get(..count).ok_or("rows")?;
            let bytes = out.get_mut(..length).ok_or("length")?;
            assert!(set.encode_ciphertext(u, &v, bytes).is_none());
            assert_eq!(out, [0x5a; 1569]);
        }
        // Simulate an internal invariant violation after all u rows succeeded.
        *v.0.last_mut().ok_or("v")? = 3329;
        let u = rows.get(..k).ok_or("rows")?;
        let bytes = out.get_mut(..size).ok_or("length")?;
        assert!(set.encode_ciphertext(u, &v, bytes).is_none());
        assert_eq!(out, [0x5a; 1569]);
    }
    Ok(())
}
