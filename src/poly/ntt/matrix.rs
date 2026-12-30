//! Public matrix entries only. The sampled values are already in NTT order.

use super::{Coefficients, Ntt3329, Ntt8380417, Poly3329, Poly8380417};
use crate::hash::{Absorber, Reader};
use crate::poly::MlDsa;

#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) enum MlKem {
    Kem512,
    Kem768,
    Kem1024,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum SampleError {
    Index,
    Limit,
}

impl MlKem {
    pub(crate) fn matrix_entry(
        self,
        rho: &[u8; 32],
        row: usize,
        col: usize,
    ) -> Result<Ntt3329, SampleError> {
        let k = match self {
            Self::Kem512 => 2,
            Self::Kem768 => 3,
            Self::Kem1024 => 4,
        };
        let reader = matrix_reader(rho, row, col, (k, k))?;
        Sampler::Kem.expand(reader).map(Ntt3329)
    }
}

impl MlDsa {
    pub(crate) fn matrix_entry(
        self,
        rho: &[u8; 32],
        row: usize,
        col: usize,
    ) -> Result<Ntt8380417, SampleError> {
        let reader = matrix_reader(rho, row, col, (self.rows(), self.columns()))?;
        Sampler::Dsa.expand(reader).map(Ntt8380417)
    }
}

fn matrix_reader(
    rho: &[u8; 32],
    row: usize,
    col: usize,
    (rows, cols): (usize, usize),
) -> Result<Reader, SampleError> {
    if row >= rows || col >= cols {
        return Err(SampleError::Index);
    }
    // FIPS 203 Algorithm 13 and FIPS 204 Algorithm 32 put the column first.
    let column = u8::try_from(col).map_err(|_| SampleError::Index)?;
    let row = u8::try_from(row).map_err(|_| SampleError::Index)?;
    let mut xof = Absorber::shake128();
    xof.update(rho);
    xof.update(&[column, row]);
    Ok(xof.finalize())
}

#[derive(Clone, Copy)]
enum Sampler {
    Kem,
    Dsa,
}

impl Sampler {
    fn expand(self, mut reader: Reader) -> Result<Coefficients, SampleError> {
        let result = self.sample(|bytes| reader.read(bytes));
        if result.is_err() {
            reader.discard();
        }
        result
    }

    fn candidates(self, bytes: [u8; 3]) -> [Option<i64>; 2] {
        let [x, y, z] = bytes.map(i64::from);
        match self {
            Self::Kem => {
                // FIPS 203 Algorithm 7. The two 12-bit values share byte y.
                let a = x | ((y & 15) << 8);
                let b = (y >> 4) | (z << 4);
                [
                    (a < Poly3329::Q).then_some(a),
                    (b < Poly3329::Q).then_some(b),
                ]
            }
            Self::Dsa => {
                // FIPS 204 Algorithm 14. Discard the top bit before comparing.
                let a = x | (y << 8) | ((z & 127) << 16);
                [(a < Poly8380417::Q).then_some(a), None]
            }
        }
    }

    fn sample(self, mut read: impl FnMut(&mut [u8; 3])) -> Result<Coefficients, SampleError> {
        // Limits count whole three-byte draws, including rejected candidates.
        let limit = match self {
            Self::Kem => 280, // FIPS 203 Appendix B, Table 4
            Self::Dsa => 298, // FIPS 204 Appendix C, Table 3
        };
        let mut values = [0; 256];
        let mut slots = values.iter_mut();
        let mut bytes = [0; 3];
        for _ in 0..limit {
            read(&mut bytes);
            for value in self.candidates(bytes).into_iter().flatten() {
                if let Some(slot) = slots.next() {
                    *slot = value;
                }
                // The first KEM candidate can fill the last slot by itself.
                if slots.len() == 0 {
                    return Ok(values);
                }
            }
        }
        // No partial element escapes. These public temporaries have no
        // secure-erasure guarantee. The caller discards the reader as well.
        values.fill(0);
        bytes.fill(0);
        Err(SampleError::Limit)
    }
}

const _: [MlKem; 3] = [MlKem::Kem512, MlKem::Kem768, MlKem::Kem1024];
const _: fn(MlKem, &[u8; 32], usize, usize) -> Result<Ntt3329, SampleError> = MlKem::matrix_entry;
const _: fn(MlDsa, &[u8; 32], usize, usize) -> Result<Ntt8380417, SampleError> =
    MlDsa::matrix_entry;

#[cfg(test)]
#[path = "../../../tests/internal/public_matrix.rs"]
mod tests;
