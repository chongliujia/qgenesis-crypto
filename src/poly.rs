//! Reference arithmetic in (Z/qZ)[X]/(X^256 + 1) on non-sensitive coefficients.
//! The i64 representation is internal and has no wire encoding.

pub(crate) mod mldsa;
pub(crate) mod mlkem;
mod norm;
pub(crate) mod ntt;

type Coefficients = [i64; 256];

// FIPS 203 ByteDecode and FIPS 204 SimpleBitUnpack share the same
// least-significant-bit-first layout. Interpretation stays with the caller.
fn unpack_fields(input: &[u8], width: usize) -> Option<Coefficients> {
    if !(1..=20).contains(&width) || input.len() != 32 * width {
        return None;
    }
    let mut bytes = input.iter();
    let mask = (1_u32 << width) - 1;
    let mut word = 0_u32;
    let mut bits = 0;
    let mut out = [0; 256];
    for field in &mut out {
        // At most 19 live bits before a refill, 27 afterwards.
        while bits < width {
            word |= u32::from(*bytes.next()?) << bits;
            bits += 8;
        }
        *field = i64::from(word & mask);
        word >>= width;
        bits -= width;
    }
    Some(out)
}

// FIPS 204, Table 1. The public matrix has k rows and l columns.
#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) enum MlDsa {
    Dsa44,
    Dsa65,
    Dsa87,
}

impl MlDsa {
    fn rows(self) -> usize {
        match self {
            Self::Dsa44 => 4,
            Self::Dsa65 => 6,
            Self::Dsa87 => 8,
        }
    }

    fn columns(self) -> usize {
        match self {
            Self::Dsa44 => 4,
            Self::Dsa65 => 5,
            Self::Dsa87 => 7,
        }
    }
}

const _: [MlDsa; 3] = [MlDsa::Dsa44, MlDsa::Dsa65, MlDsa::Dsa87];

// A monomial X^i shifts the right operand by i places. The first 256-i
// terms still fit. The remaining i cross X^256 = -1 and change sign.
// Each output accumulates exactly 256 products, so even an intermediate
// sum has magnitude <= 256 * 8_380_416^2 = 17_979_231_317_262_336.
fn convolution(left: &Coefficients, right: &Coefficients) -> Coefficients {
    let mut sums = [0; 256];
    for (i, &a) in left.iter().enumerate() {
        // i is in 0..256. Both splits are in bounds, and each pair of
        // matching slices has the same length, even for an empty wrap.
        let (wrapped, direct) = sums.split_at_mut(i);
        let (low, high) = right.split_at(direct.len());
        for (sum, &b) in direct.iter_mut().zip(low) {
            *sum += a * b;
        }
        for (sum, &b) in wrapped.iter_mut().zip(high) {
            *sum -= a * b;
        }
    }
    sums
}

// Only the two fixed moduli below can be constructed. Separate types keep
// coefficients from different rings out of the same operation.
macro_rules! define_ring {
    ($name:ident, $q:literal) => {
        pub(crate) struct $name(Coefficients);

        impl $name {
            const Q: i64 = $q;

            pub(crate) fn from_coefficients(values: Coefficients) -> Option<Self> {
                if values.iter().all(|v| (0..Self::Q).contains(v)) {
                    Some(Self(values))
                } else {
                    None
                }
            }

            pub(crate) fn coefficients(&self) -> &Coefficients {
                &self.0
            }

            #[must_use]
            pub(crate) fn add(&self, rhs: &Self) -> Self {
                let mut out = [0; 256];
                for (dest, (&a, &b)) in out.iter_mut().zip(self.0.iter().zip(&rhs.0)) {
                    *dest = (a + b).rem_euclid(Self::Q); // at most 2(q-1) before reduction
                }
                Self(out)
            }

            #[must_use]
            pub(crate) fn sub(&self, rhs: &Self) -> Self {
                let mut out = [0; 256];
                for (dest, (&a, &b)) in out.iter_mut().zip(self.0.iter().zip(&rhs.0)) {
                    *dest = (a - b).rem_euclid(Self::Q); // magnitude at most q-1
                }
                Self(out)
            }

            #[must_use]
            pub(crate) fn mul(&self, rhs: &Self) -> Self {
                let mut sums = convolution(&self.0, &rhs.0);
                for value in &mut sums {
                    *value = value.rem_euclid(Self::Q);
                }
                Self(sums)
            }
        }

        // Pin the private contract until there are library consumers.
        const _: fn(Coefficients) -> Option<$name> = $name::from_coefficients;
        const _: fn(&$name) -> &Coefficients = $name::coefficients;
        const _: fn(&$name, &$name) -> $name = $name::add;
        const _: fn(&$name, &$name) -> $name = $name::sub;
        const _: fn(&$name, &$name) -> $name = $name::mul;
    };
}

define_ring!(Poly3329, 3_329);
define_ring!(Poly8380417, 8_380_417);

#[cfg(test)]
#[path = "../tests/internal/poly.rs"]
mod tests;
