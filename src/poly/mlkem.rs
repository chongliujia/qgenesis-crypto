//! Non-sensitive public keys and synthetic ciphertexts. Parsing does not authenticate either.

pub(crate) mod exchange;
pub(crate) mod key;
pub(crate) mod preflight;
pub(crate) mod recipient;
mod spki;
pub(crate) mod workspace;

use super::{Coefficients, Poly3329, ntt::matrix::MlKem};

#[derive(Clone, Copy)]
pub(crate) enum Width {
    D1,
    D4,
    D5,
    D10,
    D11,
}

impl Width {
    fn bits(self) -> usize {
        match self {
            Self::D1 => 1,
            Self::D4 => 4,
            Self::D5 => 5,
            Self::D10 => 10,
            Self::D11 => 11,
        }
    }

    // FIPS 203 (4.7). The largest numerator is 2048 * 3328 + 1664.
    pub(crate) fn compress(self, x: i64) -> Option<i64> {
        let q = Poly3329::Q;
        if !(0..q).contains(&x) {
            return None;
        }
        let m = 1_i64 << self.bits();
        Some(((m * x + q / 2) / q) % m)
    }

    // FIPS 203 (4.8). Ties round up. The numerator is at most 6_815_487.
    pub(crate) fn decompress(self, y: i64) -> Option<i64> {
        let m = 1_i64 << self.bits();
        if !(0..m).contains(&y) {
            return None;
        }
        Some((Poly3329::Q * y + m / 2) / m)
    }
}

pub(crate) struct Ciphertext<'a> {
    packed_u: &'a [u8],
    du: Width,
    v: Packed<'a>,
}

// A borrowed view of one polynomial. Only the two accessors below produce it.
#[derive(Clone, Copy)]
pub(crate) struct Packed<'a> {
    bytes: &'a [u8],
    width: Width,
}

/// FIPS 203 Table 3. Only public lengths, never key or shared-secret contents.
#[derive(Debug, Eq, PartialEq)]
pub(crate) struct Sizes {
    pub(crate) ek: usize,
    pub(crate) expanded_dk: usize,
    pub(crate) ciphertext: usize,
}

pub(crate) const SHARED_BYTES: usize = 32;

impl MlKem {
    // Tables 2 and 3. Sizes are fixed, at most 1568 bytes in total.
    fn layout(self) -> (usize, Width, Width) {
        match self {
            Self::Kem512 => (2, Width::D10, Width::D4),
            Self::Kem768 => (3, Width::D10, Width::D4),
            Self::Kem1024 => (4, Width::D11, Width::D5),
        }
    }

    pub(crate) fn sizes(self) -> Sizes {
        let (k, du, dv) = self.layout();
        let rows = 384 * k; // 256 coefficients at 12 bits each, k <= 4
        let ek = rows + 32;
        Sizes {
            ek,
            expanded_dk: rows + ek + 64,
            ciphertext: 32 * (k * du.bits() + dv.bits()),
        }
    }

    pub(crate) fn decode_ciphertext(self, bytes: &[u8]) -> Option<Ciphertext<'_>> {
        let (k, du, dv) = self.layout();
        let u_len = 32 * k * du.bits();
        if bytes.len() != self.sizes().ciphertext {
            return None;
        }
        let (packed_u, tail) = bytes.split_at(u_len);
        Some(Ciphertext {
            packed_u,
            du,
            v: Packed {
                bytes: tail,
                width: dv,
            },
        })
    }
}

impl<'a> Ciphertext<'a> {
    pub(crate) fn u(&self, index: usize) -> Option<Packed<'a>> {
        let mut rows = self.packed_u.chunks_exact(32 * self.du.bits());
        if index >= rows.len() {
            return None;
        }
        Some(Packed {
            bytes: rows.nth(index)?,
            width: self.du,
        })
    }

    pub(crate) fn v(&self) -> Packed<'a> {
        self.v
    }
}

impl Packed<'_> {
    pub(crate) fn codes(&self) -> Option<Coefficients> {
        super::unpack_fields(self.bytes, self.width.bits())
    }

    pub(crate) fn decompress(&self) -> Option<Poly3329> {
        let mut values = self.codes()?;
        for value in &mut values {
            *value = self.width.decompress(*value)?;
        }
        Poly3329::from_coefficients(values)
    }
}

const _: Width = Width::D1;
const _: fn(Width, i64) -> Option<i64> = Width::compress;
const _: fn(MlKem, &[u8]) -> Option<Ciphertext<'_>> = MlKem::decode_ciphertext;
const _: fn(&Ciphertext<'static>, usize) -> Option<Packed<'static>> = Ciphertext::u;
const _: fn(&Ciphertext<'static>) -> Packed<'static> = Ciphertext::v;
const _: fn(&Packed<'static>) -> Option<Poly3329> = Packed::decompress;

#[cfg(test)]
#[path = "../../tests/internal/mlkem.rs"]
mod tests;
