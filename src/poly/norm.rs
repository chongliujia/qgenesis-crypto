//! Coefficient norms on non-sensitive inputs, including public ML-DSA responses.

use super::{MlDsa, Poly3329, Poly8380417};

// R01 guarantees 0 <= r < q. Each q is odd, so the two closest representatives
// never tie. At most one subtraction is needed to reach [-q/2, q/2].
fn centered(r: i64, q: i64) -> i64 {
    if r > q / 2 { r - q } else { r }
}

fn infinity_norm(values: impl Iterator<Item = i64>) -> u64 {
    values.map(i64::unsigned_abs).fold(0, u64::max)
}

macro_rules! coefficient_norm {
    ($poly:ident) => {
        impl $poly {
            pub(crate) fn centered_coefficients(&self) -> impl Iterator<Item = i64> + '_ {
                self.coefficients().iter().map(|&r| centered(r, Self::Q))
            }

            pub(crate) fn centered_infinity_norm(&self) -> u64 {
                infinity_norm(self.centered_coefficients())
            }
        }

        const _: fn(&$poly) -> u64 = $poly::centered_infinity_norm;
    };
}

coefficient_norm!(Poly3329);
coefficient_norm!(Poly8380417);

impl MlDsa {
    /// FIPS 204, Algorithm 8, line 13. Check only the norm of a decoded
    /// public response. These are signed integers and must never be reduced.
    pub(crate) fn accepts_z_norm(self, z: &[[i64; 256]]) -> bool {
        z.len() == self.columns() && z.iter().all(|row| self.accepts_z_row(row))
    }

    // The signature parser validates the byte length first, then decodes
    // one polynomial at a time. Both paths use the same strict bound.
    pub(super) fn accepts_z_row(self, row: &[i64; 256]) -> bool {
        // Table 1: gamma_1 - beta. The bound is exclusive on both sides.
        let bound = match self {
            Self::Dsa44 => (1 << 17) - 78,
            Self::Dsa65 => (1 << 19) - 196,
            Self::Dsa87 => (1 << 19) - 120,
        };
        row.iter().all(|x| x.unsigned_abs() < bound)
    }
}

const _: fn(MlDsa, &[[i64; 256]]) -> bool = MlDsa::accepts_z_norm;

#[cfg(test)]
#[path = "../../tests/internal/norm.rs"]
mod tests;
