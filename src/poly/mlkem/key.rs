//! FIPS 203 §7.2 checks for public encapsulation key encodings only.

use super::{Coefficients, MlKem, Poly3329};
use crate::poly::unpack_fields;

const ROW_BYTES: usize = 384; // 256 fields of 12 bits
type Row = [u8; ROW_BYTES];

/// The prefix holds k rows in NTT order. The seed is unrestricted.
pub(crate) struct EncapsulationKey<'a> {
    rows: &'a [Row],
    rho: &'a [u8; 32],
}

fn checked_row(row: &Row) -> Option<Coefficients> {
    let fields = unpack_fields(row, 12)?;
    // Raw 12-bit values are nonnegative. Values >= q would change under
    // ByteEncode_12(ByteDecode_12(row)), so reject before any reduction.
    if fields.iter().any(|&x| x >= Poly3329::Q) {
        return None;
    }
    Some(fields)
}

impl MlKem {
    pub(crate) fn decode_encapsulation_key(self, ek: &[u8]) -> Option<EncapsulationKey<'_>> {
        let k = match self {
            Self::Kem512 => 2,
            Self::Kem768 => 3,
            Self::Kem1024 => 4,
        };
        let (packed, rho) = ek.split_last_chunk::<32>()?;
        let (rows, tail) = packed.as_chunks::<ROW_BYTES>();
        if rows.len() != k || !tail.is_empty() {
            return None;
        }
        for row in rows {
            checked_row(row)?;
        }
        Some(EncapsulationKey { rows, rho })
    }
}

impl<'a> EncapsulationKey<'a> {
    pub(crate) fn rho(&self) -> &'a [u8; 32] {
        self.rho
    }

    pub(crate) fn t_hat(&self, index: usize) -> Option<Coefficients> {
        checked_row(self.rows.get(index)?)
    }

    pub(crate) fn encode_into(&self, out: &mut [u8]) -> Option<()> {
        let prefix_len = self.rows.len() * ROW_BYTES; // k <= 4
        if out.len() != prefix_len + self.rho.len() {
            return None;
        }

        // Stage every row before publishing anything to the caller.
        let mut scratch = [0; 4 * ROW_BYTES];
        let encoded = scratch.get_mut(..prefix_len)?;
        let (rows, _) = encoded.as_chunks_mut::<ROW_BYTES>();
        for (i, row) in rows.iter_mut().enumerate() {
            let fields = self.t_hat(i)?;
            let pairs = fields.as_chunks::<2>().0;
            let triples = row.as_chunks_mut::<3>().0;
            for (&[a, b], dest) in pairs.iter().zip(triples) {
                // Both values are below 3329. Together they fit in 24 bits.
                let packed = u32::try_from(a | (b << 12)).ok()?;
                let [low, mid, high, _] = packed.to_le_bytes();
                *dest = [low, mid, high];
            }
        }
        let (prefix, seed) = out.split_at_mut(prefix_len);
        prefix.copy_from_slice(encoded);
        seed.copy_from_slice(self.rho());
        Some(())
    }
}

const _: fn(MlKem, &[u8]) -> Option<EncapsulationKey<'_>> = MlKem::decode_encapsulation_key;
const _: fn(&EncapsulationKey<'static>, &mut [u8]) -> Option<()> = EncapsulationKey::encode_into;

#[cfg(test)]
#[path = "../../../tests/internal/mlkem_key.rs"]
mod tests;
