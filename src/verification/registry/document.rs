//! D91. Keep a local signer and management revision through both file passes.

use super::{Error, Verifier};
use crate::verification::document::{self, Accepted, readback};

// The inner verifier already binds the public key, algorithm, validity, purpose
// and generation. These two local fields distinguish otherwise equal slots and
// record successful management changes, even a suspend followed by a resume.
struct Binding<'key> {
    identity: &'key [u8],
    revision: u64,
}

#[must_use]
pub(crate) struct Document<'key, 'sig> {
    binding: Binding<'key>,
    inner: document::Document<'key, 'sig>,
}

#[must_use]
pub(crate) struct Readback<'key> {
    binding: Binding<'key>,
    inner: readback::Readback<'key>,
}

#[must_use]
pub(crate) struct Confirmed<'key> {
    binding: Binding<'key>,
    inner: readback::Confirmed<'key>,
}

impl<'key> Verifier<'key> {
    pub(crate) fn begin_document<'sig>(
        &mut self,
        now: u64,
        purpose: &[u8],
        signature: &'sig [u8],
        declared: u64,
        limit: u64,
    ) -> Result<Document<'key, 'sig>, Error>
    where
        'key: 'sig,
    {
        let inner = self
            .slot
            .begin_document(now, purpose, signature, declared, limit)?;
        Ok(Document {
            binding: Binding {
                identity: self.identity,
                revision: self.revision,
            },
            inner,
        })
    }
}

impl<'key> Document<'key, '_> {
    pub(crate) fn update(&mut self, part: &[u8]) -> Result<(), Error> {
        self.inner.update(part)
    }

    pub(crate) fn finish(self) -> Result<Readback<'key>, Error> {
        // Consume Pending here. This path must never expose direct acceptance.
        Ok(Readback {
            binding: self.binding,
            inner: self.inner.finish()?.readback(),
        })
    }
}

impl<'key> Readback<'key> {
    pub(crate) fn update(&mut self, part: &[u8]) -> Result<(), Error> {
        self.inner.update(part)
    }

    pub(crate) fn finish(self) -> Result<Confirmed<'key>, Error> {
        Ok(Confirmed {
            binding: self.binding,
            inner: self.inner.finish()?,
        })
    }
}

impl Confirmed<'_> {
    pub(crate) fn accept<'slot, 'key>(
        self,
        verifier: &'slot mut Verifier<'key>,
        now: u64,
    ) -> Result<Accepted<'slot, 'key>, Error> {
        // Preserve trusted time even if the registration no longer matches.
        verifier.slot.observe(now)?;
        if self.binding.identity != verifier.identity {
            return Err(Error::Identity);
        }
        if self.binding.revision != verifier.revision {
            return Err(Error::Revision);
        }
        self.inner.accept(&mut verifier.slot, now)
    }
}

type Signer = Verifier<'static>;
type Stream = Document<'static, 'static>;
type CopyPass = Readback<'static>;
type Checked = Confirmed<'static>;
type Begin = fn(&mut Signer, u64, &[u8], &'static [u8], u64, u64) -> Result<Stream, Error>;
type Accept = fn(Checked, &'static mut Signer, u64) -> Result<Accepted<'static, 'static>, Error>;
const _: Begin = Signer::begin_document;
const _: fn(&mut Stream, &[u8]) -> Result<(), Error> = Stream::update;
const _: fn(Stream) -> Result<CopyPass, Error> = Stream::finish;
const _: fn(&mut CopyPass, &[u8]) -> Result<(), Error> = CopyPass::update;
const _: fn(CopyPass) -> Result<Checked, Error> = CopyPass::finish;
const _: Accept = Checked::accept;

#[cfg(test)]
#[path = "../../../tests/internal/verifier_document.rs"]
mod tests;
