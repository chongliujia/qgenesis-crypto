//! FIPS 203 public data only. No encryption, decryption or secret inputs.

pub(crate) mod public;

use super::{MlKem, Poly3329, Width, key::EncapsulationKey};
use crate::{
    poly::ntt::{Ntt3329, matrix::SampleError},
    sha3::sha3_256,
};

pub(crate) struct PreparedKey<'a> {
    set: MlKem,
    key: EncapsulationKey<'a>,
    hash: [u8; 32],
}

impl MlKem {
    pub(crate) fn prepare_encapsulation(self, ek: &[u8]) -> Option<PreparedKey<'_>> {
        let key = self.decode_encapsulation_key(ek)?;
        Some(PreparedKey {
            set: self,
            key,
            hash: sha3_256(ek),
        })
    }

    // Encode only synthetic polynomials or those recovered from public bytes.
    pub(crate) fn encode_ciphertext(
        self,
        u: &[Poly3329],
        v: &Poly3329,
        out: &mut [u8],
    ) -> Option<()> {
        let (k, du, dv) = self.layout();
        let row_len = 32 * du.bits();
        let u_len = k * row_len;
        if u.len() != k || out.len() != self.sizes().ciphertext {
            return None;
        }

        // k <= 4, du <= 11, dv <= 5. Only commit complete encodings.
        let mut scratch = [0; 1568];
        let encoded = scratch.get_mut(..out.len())?;
        let (rows, last) = encoded.split_at_mut(u_len);
        for (poly, row) in u.iter().zip(rows.chunks_exact_mut(row_len)) {
            pack(poly, du, row)?;
        }
        pack(v, dv, last)?;
        out.copy_from_slice(encoded);
        Some(())
    }
}

impl PreparedKey<'_> {
    pub(super) fn set(&self) -> MlKem {
        self.set
    }

    pub(crate) fn encode_spki(&self, out: &mut [u8]) -> Option<()> {
        let header = self.set.spki_prefix()?;
        let (prefix, ek) = out.split_first_chunk_mut()?;
        // E04 stages the full raw encoding and rejects any wrong length
        // before writing. No fallible step remains after that write.
        self.key.encode_into(ek)?;
        *prefix = header;
        Some(())
    }

    pub(crate) fn hash(&self) -> &[u8; 32] {
        &self.hash
    }

    pub(crate) fn transposed(&self, row: usize, column: usize) -> Result<Ntt3329, SampleError> {
        // Algorithm 14 uses A^T. The sampler writes the original column first.
        self.set.matrix_entry(self.key.rho(), column, row)
    }
}

fn pack(poly: &Poly3329, width: Width, out: &mut [u8]) -> Option<()> {
    let mut bytes = out.iter_mut();
    let mut word = 0_u32;
    let mut bits = 0;
    for &coefficient in poly.coefficients() {
        // At most seven pending bits plus one field of at most eleven bits.
        let field = u32::try_from(width.compress(coefficient)?).ok()?;
        word |= field << bits;
        bits += width.bits();
        while bits >= 8 {
            let [low, ..] = word.to_le_bytes();
            *bytes.next()? = low;
            word >>= 8;
            bits -= 8;
        }
    }
    // 256 fields of any integer width end on a byte boundary.
    (bits == 0 && bytes.len() == 0).then_some(())
}

const _: fn(MlKem, &[u8]) -> Option<PreparedKey<'_>> = MlKem::prepare_encapsulation;
const _: for<'a> fn(&'a PreparedKey<'static>) -> &'a [u8; 32] = PreparedKey::hash;
const _: fn(&PreparedKey<'static>, usize, usize) -> Result<Ntt3329, SampleError> =
    PreparedKey::transposed;
const _: fn(MlKem, &[Poly3329], &Poly3329, &mut [u8]) -> Option<()> = MlKem::encode_ciphertext;
