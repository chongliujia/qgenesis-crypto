//! Public synthetic data for FIPS 203 compression and ciphertext layout.

use super::{MlKem, Packed, Width};

type Check = Result<(), &'static str>;
const Q: i64 = 3329;

// (width, number of codes, greatest circular reconstruction error).
const WIDTHS: [(Width, i64, i64); 5] = [
    (Width::D1, 2, 832),
    (Width::D4, 16, 104),
    (Width::D5, 32, 52),
    (Width::D10, 1024, 2),
    (Width::D11, 2048, 1),
];

// Compare distances to the two adjacent integers, resolving a tie upward.
fn nearest(n: i64, d: i64) -> i64 {
    let remainder = n % d;
    n / d + i64::from(remainder >= d - remainder)
}

#[test]
fn field_width_and_length() {
    use crate::poly::unpack_fields;

    assert_eq!(unpack_fields(&[], 0), None);
    assert_eq!(unpack_fields(&[], usize::MAX), None);
    assert_eq!(unpack_fields(&[0; 672], 21), None);
    assert_eq!(unpack_fields(&[0; 319], 10), None);
    assert_eq!(unpack_fields(&[0; 321], 10), None);
    assert_eq!(unpack_fields(&[0xff; 32], 1), Some([1; 256]));
    assert_eq!(unpack_fields(&[0xff; 640], 20), Some([1_048_575; 256]));
}

#[test]
fn exhaustive_compression() -> Check {
    for (width, m, maximum) in WIDTHS {
        let mut largest = 0;
        for x in 0..Q {
            let code = width.compress(x).ok_or("rejected residue")?;
            let rounded = nearest(x * m, Q);
            assert_eq!(code, if rounded == m { 0 } else { rounded });
            let recovered = width.decompress(code).ok_or("invalid code")?;
            let delta = (recovered - x).abs();
            largest = largest.max(delta.min(Q - delta));
        }
        assert_eq!(largest, maximum);
        for y in 0..m {
            let x = width.decompress(y).ok_or("rejected code")?;
            assert_eq!(x, nearest(y * Q, m));
            assert_eq!(width.compress(x), Some(y));
        }
    }
    Ok(())
}

#[test]
fn rounding_and_invalid_inputs() {
    for (width, m, _) in WIDTHS {
        for x in [i64::MIN, -1, Q, Q + 1, i64::MAX] {
            assert_eq!(width.compress(x), None);
        }
        for y in [i64::MIN, -1, m, m + 1, i64::MAX] {
            assert_eq!(width.decompress(y), None);
        }
        assert_eq!(width.decompress(m / 2), Some(1665));
    }
    for (x, y) in [(832, 0), (833, 1), (2496, 1), (2497, 0)] {
        assert_eq!(Width::D1.compress(x), Some(y));
    }
    for (x, y, r) in [(104, 0, 0), (105, 1, 208), (1000, 5, 1040), (3328, 0, 0)] {
        assert_eq!(Width::D4.compress(x), Some(y));
        assert_eq!(Width::D4.decompress(y), Some(r));
    }
    assert_eq!(Width::D10.compress(3328), Some(0));
    assert_eq!(Width::D11.compress(3328), Some(2047));
    assert_eq!(Width::D11.decompress(2047), Some(3327));
}

// Tables 2 and 3. Parameter set, total bytes, k, du, dv.
const LAYOUTS: [(MlKem, usize, usize, usize, usize); 3] = [
    (MlKem::Kem512, 768, 2, 10, 4),
    (MlKem::Kem768, 1088, 3, 10, 4),
    (MlKem::Kem1024, 1568, 4, 11, 5),
];

#[test]
fn ciphertext_lengths_and_indices() -> Check {
    let input = [0; 1569];
    // A malformed internal row must not be padded or partially consumed.
    for (width, m, _) in WIDTHS {
        let length = 32 * usize::try_from(m.ilog2()).map_err(|_| "bad test width")?;
        for size in [length - 1, length + 1] {
            let bytes = input.get(..size).ok_or("bad row length")?;
            let row = Packed { width, bytes };
            assert!(row.codes().is_none());
            assert!(row.decompress().is_none());
        }
    }
    for (set, len, k, _, _) in LAYOUTS {
        for size in [0, len - 1, len + 1] {
            let bytes = input.get(..size).ok_or("wrong size")?;
            assert!(set.decode_ciphertext(bytes).is_none());
        }
        let bytes = input.get(..len).ok_or("wrong size")?;
        let c = set.decode_ciphertext(bytes).ok_or("rejected ciphertext")?;
        for i in [k, k + 1, usize::MAX] {
            assert!(c.u(i).is_none());
        }
    }
    Ok(())
}

fn sample(i: usize, row: usize, width: usize) -> usize {
    (421 * i + 37 * row + 3) % (1 << width)
}

fn check_row(row: Packed<'_>, number: usize, width: usize) -> Check {
    let codes = row.codes().ok_or("missing codes")?;
    let poly = row.decompress().ok_or("missing polynomial")?;
    for (i, (code, &coefficient)) in codes.into_iter().zip(poly.coefficients()).enumerate() {
        let expected = i64::try_from(sample(i, number, width)).map_err(|_| "bad code")?;
        assert_eq!(code, expected, "row {number}, index {i}");
        assert_eq!(coefficient, nearest(expected * Q, 1 << width));
    }
    Ok(())
}

#[test]
fn packed_u_v_layout() -> Check {
    for (set, len, k, du, dv) in LAYOUTS {
        let mut input = [0; 1568];
        let mut bit = 0;
        // Independently write a single continuous stream, one bit at a time.
        for row in 0..=k {
            let width = if row == k { dv } else { du };
            for i in 0..256 {
                let mut code = sample(i, row, width);
                for _ in 0..width {
                    if code % 2 == 1 {
                        *input.get_mut(bit / 8).ok_or("bad offset")? |= 1 << (bit % 8);
                    }
                    code /= 2;
                    bit += 1;
                }
            }
        }
        assert_eq!(bit, len * 8);
        let bytes = input.get(..len).ok_or("wrong size")?;
        let c = set.decode_ciphertext(bytes).ok_or("rejected layout")?;
        for i in 0..k {
            check_row(c.u(i).ok_or("missing u")?, i, du)?;
        }
        check_row(c.v(), k, dv)?;
    }
    Ok(())
}

#[test]
fn fixed_size_public_patterns() -> Check {
    for (set, len, k, du, dv) in LAYOUTS {
        for (byte, bit) in [(0, 0), (255, 1)] {
            let input = [byte; 1568];
            let c = set
                .decode_ciphertext(input.get(..len).ok_or("bad size")?)
                .ok_or("bad input")?;
            for i in 0..k {
                assert_eq!(
                    c.u(i).ok_or("missing u")?.codes(),
                    Some([bit * ((1 << du) - 1); 256])
                );
            }
            assert_eq!(c.v().codes(), Some([bit * ((1 << dv) - 1); 256]));
        }
    }
    let mut bytes = [0; 1088];
    bytes[..5].copy_from_slice(&[0x01, 0x08, 0x30, 0xc0, 0xff]);
    bytes[960] = 0xa5;
    let c = MlKem::Kem768
        .decode_ciphertext(&bytes)
        .ok_or("bad example")?;
    let u = c.u(0).ok_or("missing u")?;
    assert_eq!(&u.codes().ok_or("missing codes")?[..4], &[1, 2, 3, 1023]);
    assert_eq!(
        &u.decompress().ok_or("missing u")?.coefficients()[..4],
        &[3, 7, 10, 3326]
    );
    assert_eq!(&c.v().codes().ok_or("missing codes")?[..2], &[5, 10]);
    assert_eq!(
        &c.v().decompress().ok_or("missing v")?.coefficients()[..2],
        &[1040, 2081]
    );
    Ok(())
}
