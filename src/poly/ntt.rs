//! FIPS 203 §4.3 and FIPS 204 §7.5–7.6 transforms for non-sensitive inputs.
//! All stored entries are canonical residues, with no Montgomery scaling.

use super::{Coefficients, Poly3329, Poly8380417};

pub(crate) mod matrix;

struct Transform {
    q: i64,
    root: i64,
    levels: u32,
    inverse_scale: i64,
}

const KEM: Transform = Transform {
    q: Poly3329::Q,
    root: 17,
    levels: 7,
    inverse_scale: 3303, // 128^-1
};

const DSA: Transform = Transform {
    q: Poly8380417::Q,
    root: 1753,
    levels: 8,
    inverse_scale: 8_347_681, // 256^-1
};

impl Transform {
    // The index fits in exactly the low 7 or 8 bits. Retain leading zeros.
    fn reverse(&self, i: usize) -> usize {
        i.reverse_bits() >> (usize::BITS - self.levels)
    }

    // The exponent is a public group parameter, at most 255. Each factor
    // stays below q, so a product is bounded by (q-1)^2 and fits in i64.
    fn root_power(&self, mut exponent: usize) -> i64 {
        let mut factor = self.root;
        let mut result = 1;
        while exponent != 0 {
            if exponent & 1 != 0 {
                result = result * factor % self.q;
            }
            factor = factor * factor % self.q;
            exponent >>= 1;
        }
        result
    }

    fn forward(&self, values: &mut Coefficients) {
        let mut index = 1;
        for layer in 0..self.levels {
            // Half-widths 128 down to 2 (KEM) or 1 (DSA). Every group
            // divides 256 exactly and both halves have the same length.
            let half = 128 >> layer;
            for group in values.chunks_exact_mut(2 * half) {
                let z = self.root_power(self.reverse(index));
                index += 1;
                let (low, high) = group.split_at_mut(half);
                for (u, v) in low.iter_mut().zip(high) {
                    let t = z * *v % self.q;
                    (*u, *v) = ((*u + t) % self.q, (*u - t).rem_euclid(self.q));
                }
            }
        }
    }

    fn inverse(&self, values: &mut Coefficients) {
        // There are 2^levels - 1 groups. Consume indices in reverse order
        // while continuing to visit groups left to right within each layer.
        let mut index = 1 << self.levels;
        for layer in (0..self.levels).rev() {
            let half = 128 >> layer;
            for group in values.chunks_exact_mut(2 * half) {
                index -= 1;
                let z = self.root_power(self.reverse(index));
                let (low, high) = group.split_at_mut(half);
                for (u, v) in low.iter_mut().zip(high) {
                    // FIPS 204 writes the second result as (-z) * (u-v).
                    let t = z * (*v - *u);
                    (*u, *v) = ((*u + *v) % self.q, t.rem_euclid(self.q));
                }
            }
        }
        for value in values {
            *value = *value * self.inverse_scale % self.q;
        }
    }
}

/// 128 pairs of coefficients of residues modulo X^2 - gamma_i.
#[must_use]
pub(crate) struct Ntt3329(Coefficients);

impl Ntt3329 {
    // Public coordinates in FIPS 203 order, without a second transform.
    pub(super) fn into_coefficients(self) -> Coefficients {
        self.0
    }

    pub(crate) fn forward(poly: &Poly3329) -> Self {
        let mut out = *poly.coefficients();
        KEM.forward(&mut out);
        Self(out)
    }

    pub(crate) fn inverse(&self) -> Poly3329 {
        let mut out = self.0;
        KEM.inverse(&mut out);
        Poly3329(out)
    }

    pub(crate) fn mul(&self, rhs: &Self) -> Self {
        let mut out = self.0;
        let left = out.as_chunks_mut::<2>().0;
        let right = rhs.0.as_chunks::<2>().0;
        for (i, (pair, &[c, d])) in left.iter_mut().zip(right).enumerate() {
            let [a, b] = *pair;
            let gamma = KEM.root_power(2 * KEM.reverse(i) + 1);
            // Reduce bd first. Each sum is at most 2(q-1)^2.
            let even = a * c + gamma * (b * d % KEM.q);
            let odd = a * d + b * c;
            *pair = [even % KEM.q, odd % KEM.q];
        }
        Self(out)
    }
}

/// 256 scalar evaluations at the prescribed odd powers of 1753.
#[must_use]
pub(crate) struct Ntt8380417(Coefficients);

impl Ntt8380417 {
    // FIPS 204, Algorithm 8. Both operands are canonical, so the sum
    // before reduction is at most 2 * (q - 1).
    pub(super) fn add_assign(&mut self, rhs: &Self) {
        for (a, &b) in self.0.iter_mut().zip(&rhs.0) {
            *a = (*a + b) % DSA.q;
        }
    }

    pub(crate) fn forward(poly: &Poly8380417) -> Self {
        let mut out = *poly.coefficients();
        DSA.forward(&mut out);
        Self(out)
    }

    pub(crate) fn inverse(&self) -> Poly8380417 {
        let mut out = self.0;
        DSA.inverse(&mut out);
        Poly8380417(out)
    }

    pub(crate) fn mul(&self, rhs: &Self) -> Self {
        let mut out = self.0;
        for (a, &b) in out.iter_mut().zip(&rhs.0) {
            *a = *a * b % DSA.q;
        }
        Self(out)
    }
}

const _: fn(&Poly3329) -> Ntt3329 = Ntt3329::forward;
const _: fn(&Ntt3329) -> Poly3329 = Ntt3329::inverse;
const _: fn(&Ntt3329, &Ntt3329) -> Ntt3329 = Ntt3329::mul;

#[cfg(test)]
#[path = "../../tests/internal/ntt.rs"]
mod tests;

// Read NTT coordinates directly in tests without exposing their representation.
#[cfg(test)]
#[path = "../../tests/internal/mlkem_exchange.rs"]
mod exchange_tests;
