//! Chapter 007, N01–N05. Synthetic and frozen public inputs only.

use super::{Ntt3329, Ntt8380417};
use crate::poly::{Poly3329, Poly8380417};

type Values = [i64; 256];
type Check<T> = Result<T, &'static str>;

const KEM: i64 = 3_329;
const DSA: i64 = 8_380_417;

// Walk zeta, zeta^3, ... in ordinary order. Scatter to the bit-reversed
// positions from FIPS 203 §4.3 and FIPS 204 §2.5 (corrected evaluation points).
fn points<const N: usize>(q: i64, zeta: i64) -> Check<[i64; N]> {
    let mut out = [0; N];
    let mut value = zeta;
    for exponent_index in 0..N {
        let mut position = 0;
        for bit in 0..N.ilog2() {
            position = 2 * position + ((exponent_index >> bit) & 1);
        }
        *out.get_mut(position).ok_or("invalid bit reversal")? = value;
        value = value * zeta % q * zeta % q;
    }
    Ok(out)
}

fn monomial(degree: usize) -> Values {
    core::array::from_fn(|i| i64::from(i == degree))
}

fn dense(q: i64) -> Values {
    let mut values = [0; 256];
    for (i, x) in (0_i64..).zip(&mut values) {
        *x = 1 + (257 * i * i + 65_537 * i + 79) % (q - 1);
    }
    values
}

#[test]
fn basis_and_evaluation_order() -> Check<()> {
    let gammas = points::<128>(KEM, 17)?;
    let roots = points::<256>(DSA, 1_753)?;
    assert_eq!(gammas.first_chunk::<4>(), Some(&[17, 3_312, 2_761, 568]));
    assert_eq!(
        roots.first_chunk::<4>(),
        Some(&[1_753, 8_378_664, 6_444_997, 1_935_420])
    );

    // Start at 1 and multiply by X to generate each column independently
    // of the butterfly schedule. In a quadratic factor X(a+bX) = gamma*b+aX.
    let mut pairs: Values = core::array::from_fn(|i| i64::from(i % 2 == 0));
    let mut scalars = [1; 256];
    for degree in 0..256 {
        let input = monomial(degree);
        let a = Poly3329::from_coefficients(input).ok_or("invalid KEM monomial")?;
        let b = Poly8380417::from_coefficients(input).ok_or("invalid DSA monomial")?;
        assert_eq!(Ntt3329::forward(&a).0, pairs, "KEM X^{degree}");
        assert_eq!(Ntt8380417::forward(&b).0, scalars, "DSA X^{degree}");
        assert_eq!(Ntt3329(pairs).inverse().coefficients(), &input);
        assert_eq!(Ntt8380417(scalars).inverse().coefficients(), &input);
        for (pair, &gamma) in pairs.as_chunks_mut::<2>().0.iter_mut().zip(&gammas) {
            let [u, v] = *pair;
            *pair = [gamma * v % KEM, u];
        }
        for (value, &root) in scalars.iter_mut().zip(&roots) {
            *value = *value * root % DSA;
        }
    }
    Ok(())
}

fn read_values(fields: &mut core::str::Split<'_, char>, q: i64) -> Check<Values> {
    let mut values = [0; 256];
    for x in &mut values {
        *x = fields
            .next()
            .ok_or("short vector")?
            .parse()
            .map_err(|_| "invalid integer")?;
        assert!((0..q).contains(x));
    }
    Ok(values)
}

#[test]
fn frozen_transforms() -> Check<()> {
    let mut rows = include_str!("../vectors/ntt.txt").lines();
    for q in [KEM, DSA] {
        for (name, input) in [
            ("one", monomial(0)),
            ("x", monomial(1)),
            ("x2", monomial(2)),
            ("dense", dense(q)),
        ] {
            let mut fields = rows.next().ok_or("missing vector")?.split(' ');
            assert_eq!(fields.next().ok_or("missing modulus")?.parse(), Ok(q));
            assert_eq!(fields.next(), Some(name));
            assert_eq!(read_values(&mut fields, q)?, input);
            let expected = read_values(&mut fields, q)?;
            assert!(fields.next().is_none());

            // Feed the frozen output directly to the inverse transform.
            if q == KEM {
                let a = Poly3329::from_coefficients(input).ok_or("invalid KEM vector")?;
                assert_eq!(Ntt3329::forward(&a).0, expected, "KEM {name}");
                assert_eq!(Ntt3329(expected).inverse().coefficients(), &input);
            } else {
                let a = Poly8380417::from_coefficients(input).ok_or("invalid DSA vector")?;
                assert_eq!(Ntt8380417::forward(&a).0, expected, "DSA {name}");
                assert_eq!(Ntt8380417(expected).inverse().coefficients(), &input);
            }
        }
    }
    assert!(rows.next().is_none());
    Ok(())
}

#[test]
fn inverse_recovers_canonical_inputs() -> Check<()> {
    for q in [KEM, DSA] {
        for input in [[0; 256], [q - 1; 256], monomial(255), dense(q)] {
            if q == KEM {
                let poly = Poly3329::from_coefficients(input).ok_or("invalid KEM input")?;
                let ntt = Ntt3329::forward(&poly);
                assert!(ntt.0.iter().all(|x| (0..q).contains(x)));
                assert_eq!(ntt.inverse().coefficients(), &input);
            } else {
                let poly = Poly8380417::from_coefficients(input).ok_or("invalid DSA input")?;
                let ntt = Ntt8380417::forward(&poly);
                assert!(ntt.0.iter().all(|x| (0..q).contains(x)));
                assert_eq!(ntt.inverse().coefficients(), &input);
            }
        }
    }
    Ok(())
}

#[test]
fn quadratic_and_pointwise_products() -> Check<()> {
    let x = Ntt3329(core::array::from_fn(|i| i64::from(i % 2 == 1)));
    let square = x.mul(&x);
    let extreme = Ntt3329([KEM - 1; 256]);
    let product = extreme.mul(&extreme);
    for ((&gamma, &xx), &other) in points::<128>(KEM, 17)?
        .iter()
        .zip(square.0.as_chunks::<2>().0)
        .zip(product.0.as_chunks::<2>().0)
    {
        assert_eq!(xx, [gamma, 0]);
        // (-1 - X)^2 = 1 + gamma + 2X in each quadratic factor.
        assert_eq!(other, [(1 + gamma) % KEM, 2]);
    }

    let a = Ntt8380417(points::<256>(DSA, 1_753)?);
    let b = Ntt8380417(dense(DSA));
    let ab = a.mul(&b);
    for ((&u, &v), &w) in a.0.iter().zip(&b.0).zip(&ab.0) {
        assert_eq!(w, (u * v) % DSA);
    }
    Ok(())
}

#[test]
fn products_match_schoolbook() -> Check<()> {
    for q in [KEM, DSA] {
        let a = dense(q);
        let mut b = a;
        b.reverse();
        for (left, right) in [
            (a, [0; 256]),
            (a, monomial(0)),
            (monomial(255), monomial(1)),
            (monomial(255), monomial(255)),
            ([q - 1; 256], [q - 1; 256]),
            (a, b),
        ] {
            if q == KEM {
                let p = Poly3329::from_coefficients(left).ok_or("invalid KEM factor")?;
                let r = Poly3329::from_coefficients(right).ok_or("invalid KEM factor")?;
                let ab = Ntt3329::forward(&p).mul(&Ntt3329::forward(&r));
                assert!(ab.0.iter().all(|x| (0..q).contains(x)));
                assert_eq!(ab.inverse().coefficients(), p.mul(&r).coefficients());
            } else {
                let p = Poly8380417::from_coefficients(left).ok_or("invalid DSA factor")?;
                let r = Poly8380417::from_coefficients(right).ok_or("invalid DSA factor")?;
                let ab = Ntt8380417::forward(&p).mul(&Ntt8380417::forward(&r));
                assert!(ab.0.iter().all(|x| (0..q).contains(x)));
                assert_eq!(ab.inverse().coefficients(), p.mul(&r).coefficients());
            }
        }
    }
    Ok(())
}
