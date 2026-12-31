//! FIPS 203 Algorithm 14, public inputs only. No random bytes or secret operations.

use super::{PreparedKey, SampleError};
use crate::{
    poly::{
        Coefficients,
        mlkem::{recipient::Checked, workspace},
    },
    requests::{
        Field,
        readiness::{self, Generation, Source},
    },
};

#[derive(Debug, Eq, PartialEq)]
pub(crate) enum Error {
    Workspace(workspace::Error),
    Rows,
    Encoding,
    Sample(SampleError),
    Source(readiness::Error),
}

// Scratch cells stay opaque until the whole operation has been checked.
// Each slot is one 256-coordinate polynomial, not a row of k polynomials.
#[repr(transparent)]
pub(crate) struct PublicRow([u16; 256]);

impl PublicRow {
    pub(crate) const EMPTY: Self = Self([0; 256]);

    fn store(&mut self, values: Coefficients) -> Result<(), Error> {
        for (dst, value) in self.0.iter_mut().zip(values) {
            // Neither a negative nor a noncanonical residue may be narrowed.
            *dst = u16::try_from(value)
                .ok()
                .filter(|&x| x < 3329)
                .ok_or(Error::Encoding)?;
        }
        Ok(())
    }
}

pub(crate) struct Resources<'a> {
    pub(crate) workspace_bytes: usize,
    pub(crate) workspace_alignment: usize,
    pub(crate) rows: &'a mut [PublicRow],
}

pub(crate) struct Expanded<'a> {
    checked: Checked<'a>,
    vector: &'a [PublicRow],
    transpose: &'a [PublicRow],
}

impl Expanded<'_> {
    pub(crate) fn hash(&self) -> &[u8; 32] {
        self.checked.key().hash()
    }

    pub(crate) fn t_hat(&self, index: usize) -> Option<&[u16; 256]> {
        self.vector.get(index).map(|entry| &entry.0)
    }

    pub(crate) fn transposed(&self, row: usize, col: usize) -> Option<&[u16; 256]> {
        let k = self.vector.len();
        if row >= k || col >= k {
            return None;
        }
        // k is 2, 3 or 4. Both bounds are checked before flattening.
        self.transpose.get(row * k + col).map(|entry| &entry.0)
    }
}

impl<'a> Checked<'a> {
    pub(crate) fn prepare_public(
        self,
        resources: Resources<'a>,
        current: Generation,
        source: Option<&mut Source>,
        report: impl FnMut(Field, usize) -> Option<usize>,
    ) -> Result<Expanded<'a>, Error> {
        self.prepare_with(resources, (current, source), report, |key, i, j| {
            Ok(key.transposed(i, j)?.into_coefficients())
        })
    }

    // Only this module may inject a failed public sampler for the order tests.
    fn prepare_with(
        self,
        Resources {
            workspace_bytes,
            workspace_alignment,
            rows,
        }: Resources<'a>,
        (current, source): (Generation, Option<&mut Source>),
        report: impl FnMut(Field, usize) -> Option<usize>,
        mut sample: impl FnMut(&PreparedKey<'_>, usize, usize) -> Result<Coefficients, SampleError>,
    ) -> Result<Expanded<'a>, Error> {
        self.encapsulation_workspace()
            .check(workspace_bytes, workspace_alignment)
            .map_err(Error::Workspace)?;
        let key = self.key();
        let (vector, transpose) = expand(key, rows, |i, j| sample(key, i, j))?;
        // No source report before every public coordinate is available.
        self.plan()
            .check_source(current, source, report)
            .map_err(Error::Source)?;
        Ok(Expanded {
            checked: self,
            vector,
            transpose,
        })
    }
}

fn expand<'a>(
    key: &PreparedKey<'_>,
    rows: &'a mut [PublicRow],
    mut sample: impl FnMut(usize, usize) -> Result<Coefficients, SampleError>,
) -> Result<(&'a [PublicRow], &'a [PublicRow]), Error> {
    let (k, _, _) = key.set().layout();
    if rows.len() != k + k * k {
        return Err(Error::Rows);
    }
    let (vector, transpose) = rows.split_at_mut(k);
    for (index, entry) in vector.iter_mut().enumerate() {
        entry.store(key.key.t_hat(index).ok_or(Error::Encoding)?)?;
    }
    for (i, row) in transpose.chunks_exact_mut(k).enumerate() {
        for (j, entry) in row.iter_mut().enumerate() {
            entry.store(sample(i, j).map_err(Error::Sample)?)?;
        }
    }
    Ok((vector, transpose))
}

type Prepare = fn(
    Checked<'static>,
    Resources<'static>,
    Generation,
    Option<&mut Source>,
    fn(Field, usize) -> Option<usize>,
) -> Result<Expanded<'static>, Error>;
const _: Prepare = Checked::prepare_public;
const _: PublicRow = PublicRow::EMPTY;
const _: for<'a> fn(&'a Expanded<'static>) -> &'a [u8; 32] = Expanded::hash;
const _: for<'a> fn(&'a Expanded<'static>, usize) -> Option<&'a [u16; 256]> = Expanded::t_hat;
const _: for<'a> fn(&'a Expanded<'static>, usize, usize) -> Option<&'a [u16; 256]> =
    Expanded::transposed;

#[cfg(test)]
#[path = "../../../../tests/internal/mlkem_public_inputs.rs"]
mod tests;
