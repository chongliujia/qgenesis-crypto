//! Chapter 006, R01–R04. Only synthetic, non-sensitive coefficients.

use super::{Poly3329, Poly8380417};

type Coefficients = [i64; 256];
type Check<T> = Result<T, &'static str>;

// Keep the expected moduli independent of the implementation's constants.
macro_rules! each_ring {
    ($poly:ident, $q:ident, $case:block) => {{
        {
            type $poly = Poly3329;
            let $q = 3_329_i64;
            $case
        }
        {
            type $poly = Poly8380417;
            let $q = 8_380_417_i64;
            $case
        }
    }};
}

fn asymmetric_inputs(q: i64) -> (Coefficients, Coefficients) {
    let mut left = [0; 256];
    let mut right = [0; 256];
    for (i, (a, b)) in (0_i64..).zip(left.iter_mut().zip(&mut right)) {
        *a = (31_337 * i * i + 101 * i + q - 1) % q;
        *b = (i * i * i + 91_307 * i + 1) % q;
    }
    (left, right)
}

#[test]
fn canonical_inputs_and_rejection() -> Check<()> {
    each_ring!(Poly, q, {
        for input in [[0; 256], [q - 1; 256], asymmetric_inputs(q).0] {
            let p = Poly::from_coefficients(input).ok_or("rejected canonical input")?;
            assert_eq!(p.coefficients(), &input, "q={q}");
        }
        for position in 0..256 {
            for invalid in [i64::MIN, -1, q, q + 1, i64::MAX] {
                let mut input = [0; 256];
                *input.get_mut(position).ok_or("invalid position")? = invalid;
                assert!(
                    Poly::from_coefficients(input).is_none(),
                    "q={q}, position={position}, value={invalid}"
                );
            }
        }
    });
    Ok(())
}

#[test]
fn canonical_sum_and_difference() -> Check<()> {
    each_ring!(Poly, q, {
        let (left, right) = asymmetric_inputs(q);
        for (a, b) in [
            (left, right),
            (right, right),
            ([0; 256], [1; 256]),
            ([q - 1; 256], [1; 256]),
            ([q - 1; 256], [q - 1; 256]),
        ] {
            let p = Poly::from_coefficients(a).ok_or("invalid left input")?;
            let r = Poly::from_coefficients(b).ok_or("invalid right input")?;
            let sum = p.add(&r);
            let difference = p.sub(&r);
            let outputs = sum.coefficients().iter().zip(difference.coefficients());
            for ((x, y), (&s, &d)) in a.into_iter().zip(b).zip(outputs) {
                assert_eq!(s, if x >= q - y { x - (q - y) } else { x + y });
                assert_eq!(d, if x < y { q - (y - x) } else { x - y });
                assert!((0..q).contains(&s) && (0..q).contains(&d));
            }
        }
    });
    Ok(())
}

#[test]
fn monomial_wrap_and_dense_bounds() -> Check<()> {
    each_ring!(Poly, q, {
        let monomial =
            |degree, value| core::array::from_fn(|k| if k == degree { value } else { 0 });
        let top = Poly::from_coefficients(monomial(255, 1)).ok_or("rejected X^255")?;
        let x = Poly::from_coefficients(monomial(1, 1)).ok_or("rejected X")?;
        assert_eq!(top.mul(&x).coefficients(), &monomial(0, q - 1));
        assert_eq!(top.mul(&top).coefficients(), &monomial(254, q - 1));

        let p = Poly::from_coefficients([q - 1; 256]).ok_or("rejected upper bound")?;
        let dense = p.mul(&p);
        // Each product is 1 modulo q. At k = 255 all 256 terms add.
        for (k, &value) in (0_i64..).zip(dense.coefficients()) {
            let count = (k + 1) - (255 - k);
            assert_eq!(
                value,
                if count < 0 { q + count } else { count },
                "q={q}, k={k}"
            );
        }
    });
    Ok(())
}

// Y = X^64 gives Y^4 = -1. The coefficient modulus is still q, not 17.
fn embed([a, b, c, d]: [i64; 4]) -> Coefficients {
    let mut out = [0; 256];
    out[0] = a;
    out[64] = b;
    out[128] = c;
    out[192] = d;
    out
}

#[test]
fn chapter_four_term_embedding() -> Check<()> {
    each_ring!(Poly, q, {
        // Appending zeros keeps X^4 at index 4. It cannot reproduce Y^4 = -1.
        let mut a = [0; 256];
        let mut b = [0; 256];
        a[0] = 1;
        a[1] = 2;
        b[0] = 3;
        b[3] = 1;
        let left = Poly::from_coefficients(a).ok_or("invalid padded input")?;
        let right = Poly::from_coefficients(b).ok_or("invalid padded input")?;
        let mut padded = [0; 256];
        padded[..5].copy_from_slice(&[3, 6, 0, 1, 2]);
        assert_eq!(left.mul(&right).coefficients(), &padded);

        for (a, b, product) in [
            ([1, 2, 0, 0], [3, 0, 0, 1], [1, 6, 0, 1]),
            ([0, 0, 0, 1], [0, 0, 1, 0], [0, q - 1, 0, 0]),
            ([q - 4, 0, 1, 0], [4, 0, 1, 0], [q - 17, 0, 0, 0]),
            // Copying the old residue 13 changes the first factor.
            ([13, 0, 1, 0], [4, 0, 1, 0], [51, 0, 17, 0]),
        ] {
            let p = Poly::from_coefficients(embed(a)).ok_or("invalid first factor")?;
            let r = Poly::from_coefficients(embed(b)).ok_or("invalid second factor")?;
            assert_eq!(p.mul(&r).coefficients(), &embed(product), "q={q}");
        }
    });
    Ok(())
}

// Multiply in Z[X] before applying either modulus. Degrees 256..=510
// contribute with a minus sign to 0..=254. Degree 255 has no high partner.
fn full_convolution(a: &Coefficients, b: &Coefficients, q: i64) -> Check<Coefficients> {
    let mut ordinary = [0_i128; 511];
    for (i, &x) in a.iter().enumerate() {
        for (slot, &y) in ordinary.iter_mut().skip(i).zip(b) {
            *slot += i128::from(x) * i128::from(y);
        }
    }
    let (low, high) = ordinary.split_at_mut(256);
    for (value, &higher) in low.iter_mut().zip(high.iter()) {
        *value -= higher;
    }
    let mut out = [0; 256];
    for (dst, &value) in out.iter_mut().zip(low.iter()) {
        let r = value % i128::from(q);
        let residue = i64::try_from(r).map_err(|_| "residue out of range")?;
        *dst = if residue < 0 { q + residue } else { residue };
    }
    Ok(out)
}

#[test]
fn products_match_full_convolution() -> Check<()> {
    each_ring!(Poly, q, {
        let (a, b) = asymmetric_inputs(q);
        let p = Poly::from_coefficients(a).ok_or("invalid first factor")?;
        let r = Poly::from_coefficients(b).ok_or("invalid second factor")?;
        let zero = Poly::from_coefficients([0; 256]).ok_or("rejected zero")?;
        let one = Poly::from_coefficients(embed([1, 0, 0, 0])).ok_or("rejected one")?;
        assert_eq!(p.mul(&zero).coefficients(), &[0; 256]);
        assert_eq!(p.mul(&one).coefficients(), &a);
        let expected = full_convolution(&a, &b, q)?;
        assert_eq!(p.mul(&r).coefficients(), &expected, "q={q}");
        assert_eq!(r.mul(&p).coefficients(), &expected, "q={q}");
        assert_eq!(p.mul(&p).coefficients(), &full_convolution(&a, &a, q)?);
        assert_eq!(p.coefficients(), &a);
        assert_eq!(r.coefficients(), &b);
    });
    Ok(())
}
