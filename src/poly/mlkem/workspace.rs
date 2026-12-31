//! W67. Public byte offsets only. No storage, keys or randomness.

use super::{MlKem, SHARED_BYTES, recipient::Checked};
use crate::requests::KemOperation;
use core::ops::Range;

const POLY: usize = 256 * 8;
const ALIGNMENT: usize = 8;

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Error {
    Alignment,
    Capacity,
}

// Only an identifier is copied, never a buffer or a workspace value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Region {
    MatrixEntry,
    Vectors,
    Scratch,
    States,
    Sampling,
    PackedRow,
    Fields,
    Recomputed,
    PublicOutput,
    PrivateOutput,
}

// Private construction keeps all lengths bounded and divisible by eight.
pub(crate) struct Layout {
    vectors: usize,
    fields: usize,
    recomputed: usize,
    public_output: usize,
    private_output: usize,
}

impl MlKem {
    pub(crate) fn workspace(self, operation: KemOperation) -> Layout {
        let (k, _, _) = self.layout();
        let sizes = self.sizes();
        // Count fixed 32-byte fields separately from staged outputs.
        let (fields, recomputed, public_output, private_output) = match operation {
            KemOperation::Generate => (4, 0, sizes.ek, sizes.expanded_dk),
            KemOperation::Encapsulate => (3, 0, sizes.ciphertext, SHARED_BYTES),
            KemOperation::Decapsulate => (5, sizes.ciphertext, 0, SHARED_BYTES),
        };
        Layout {
            vectors: 2 * k * POLY,
            fields: fields * 32,
            recomputed,
            public_output,
            private_output,
        }
    }
}

impl Checked<'_> {
    pub(crate) fn encapsulation_workspace(&self) -> Layout {
        self.key().set().workspace(KemOperation::Encapsulate)
    }
}

impl Layout {
    // W67.1. At most 33,112 bytes in total. Zero-length entries are absent.
    fn lengths(&self) -> [(Region, usize); 10] {
        [
            (Region::MatrixEntry, POLY),
            (Region::Vectors, self.vectors),
            (Region::Scratch, 4 * POLY),
            (Region::States, 2 * 200),
            (Region::Sampling, 280 * 3),
            (Region::PackedRow, 384),
            (Region::Fields, self.fields),
            (Region::Recomputed, self.recomputed),
            (Region::PublicOutput, self.public_output),
            (Region::PrivateOutput, self.private_output),
        ]
    }

    pub(crate) fn bytes(&self) -> usize {
        self.lengths().into_iter().map(|(_, len)| len).sum()
    }

    pub(crate) fn range(&self, region: Region) -> Option<Range<usize>> {
        let mut start = 0;
        for (kind, len) in self.lengths() {
            if kind == region {
                return (len != 0).then_some(start..start + len);
            }
            start += len;
        }
        None
    }

    pub(crate) fn check(&self, available: usize, alignment: usize) -> Result<(), Error> {
        if alignment < ALIGNMENT || !alignment.is_power_of_two() {
            return Err(Error::Alignment);
        }
        if available < self.bytes() {
            return Err(Error::Capacity);
        }
        Ok(())
    }
}

const _: fn(MlKem, KemOperation) -> Layout = MlKem::workspace;
const _: fn(&Checked<'static>) -> Layout = Checked::encapsulation_workspace;
const _: fn(&Layout, Region) -> Option<Range<usize>> = Layout::range;
const _: fn(&Layout, usize, usize) -> Result<(), Error> = Layout::check;

#[cfg(test)]
#[path = "../../../tests/internal/mlkem_workspace.rs"]
mod tests;
