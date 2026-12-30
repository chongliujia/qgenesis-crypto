//! Chapter 008, C01–C04. Synthetic public coefficients only.

use super::{MlDsa, Poly3329, Poly8380417, centered, infinity_norm};

type Check = Result<(), &'static str>;

#[test]
fn chapter_centered_residues() {
    let expected = [0, 1, 2, 3, 4, 5, 6, 7, 8, -8, -7, -6, -5, -4, -3, -2, -1];
    for (r, value) in (0..17).zip(expected) {
        let got = centered(r, 17);
        assert_eq!(got, value);
        assert_eq!(got.rem_euclid(17), r);
    }
    let pair = [16, 2].map(|r| centered(r, 17));
    assert_eq!(pair, [-1, 2]);
    assert_eq!(infinity_norm(pair.into_iter()), 2);
}

#[test]
fn canonical_coefficients_and_norms() -> Check {
    macro_rules! check_ring {
        ($poly:ident, $q:literal) => {{
            let q = $q;
            let half = q / 2;
            let zero = $poly::from_coefficients([0; 256]).ok_or("rejected zero")?;
            assert_eq!(zero.centered_infinity_norm(), 0);

            // The smaller of the two distances to adjacent multiples of q
            // gives the magnitude without applying the centering rule.
            for pos in 0..256 {
                let mut input = [q - 1; 256];
                for r in [2, q - 2, half - 1, half, half + 1, half + 2] {
                    *input.get_mut(pos).ok_or("bad position")? = r;
                    let poly = $poly::from_coefficients(input).ok_or("rejected canonical input")?;
                    let expected = u64::try_from(r.min(q - r)).map_err(|_| "negative distance")?;
                    assert_eq!(poly.centered_infinity_norm(), expected);
                    let mut values = poly.centered_coefficients();
                    for x in input {
                        // Shift the residue interval before taking the modulus.
                        let representative = (x + half) % q - half;
                        assert_eq!(values.next(), Some(representative));
                    }
                    assert_eq!(values.next(), None);
                    assert_eq!(poly.coefficients(), &input);
                }
            }
        }};
    }
    check_ring!(Poly3329, 3_329_i64);
    check_ring!(Poly8380417, 8_380_417_i64);
    Ok(())
}

// Hand-calculated from FIPS 204, Table 1. Keep independent of the parameter
// accessors and the implementation's arithmetic for gamma_1 - beta.
const CASES: [(MlDsa, usize, i64); 3] = [
    (MlDsa::Dsa44, 4, 130_994),
    (MlDsa::Dsa65, 5, 524_092),
    (MlDsa::Dsa87, 7, 524_168),
];

#[test]
fn decoded_z_dimensions_and_extremes() -> Check {
    for (set, columns, _) in CASES {
        let mut rows = [[0; 256]; 8];
        for count in 0..=rows.len() {
            let z = rows.get(..count).ok_or("bad row count")?;
            assert_eq!(set.accepts_z_norm(z), count == columns);
        }
        let z = rows.get_mut(..columns).ok_or("bad dimension")?;
        for x in [
            i64::MIN,
            i64::MAX,
            8_380_416,
            -8_380_416,
            8_380_417,
            -8_380_417,
        ] {
            *z.as_flattened_mut().last_mut().ok_or("empty response")? = x;
            assert!(!set.accepts_z_norm(z), "columns={columns}, x={x}");
        }
    }
    Ok(())
}

#[test]
fn strict_z_bounds_in_every_position() -> Check {
    for (set, columns, bound) in CASES {
        let mut rows = [[0; 256]; 7];
        let z = rows.get_mut(..columns).ok_or("bad dimension")?;
        for pos in 0..columns * 256 {
            for x in [bound - 1, bound, bound + 1, 1 - bound, -bound, -bound - 1] {
                *z.as_flattened_mut().get_mut(pos).ok_or("bad position")? = x;
                assert_eq!(
                    set.accepts_z_norm(z),
                    -bound < x && x < bound,
                    "columns={columns}, position={pos}, x={x}"
                );
            }
            *z.as_flattened_mut().get_mut(pos).ok_or("bad position")? = 0;
        }
    }
    Ok(())
}
