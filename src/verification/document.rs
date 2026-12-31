//! D80. Detached pure signatures on non-sensitive streams. The application
//! owns one authoritative slot, the byte limit, the file snapshot and time.

pub(crate) mod readback;

use super::{Error, Key, KeySlot, Scheme};
use crate::{
    poly::mldsa::verify as ml,
    sha3::Sha3_256,
    slh::{Shape, SlhDsa, verify as slh},
};

enum Engine<'a> {
    Ml(ml::Verification<'a>),
    Slh(slh::Verification<'a>),
}

// Borrow the public inputs, not the slot. Revocations and rotations must be
// possible while an untrusted source is still supplying chunks.
struct Binding<'key> {
    scheme: Scheme,
    key: Key<'key>,
    purpose: &'key [u8],
    started: u64,
    declared: u64,
}

pub(crate) struct Document<'key, 'sig> {
    binding: Binding<'key>,
    engine: Engine<'sig>,
    id: Sha3_256,
    remaining: Option<u64>,
}

/// No content identifier is visible until current policy has been rechecked.
#[must_use]
pub(crate) struct Pending<'key> {
    binding: Binding<'key>,
    digest: [u8; 32],
}

/// Only identifies the original snapshot. This does not authenticate a file path.
pub(crate) struct Accepted<'slot, 'key> {
    slot: &'slot mut KeySlot<'key>,
    digest: [u8; 32],
    len: u64,
}

impl<'key> KeySlot<'key> {
    pub(crate) fn begin_document<'sig>(
        &mut self,
        now: u64,
        expected_purpose: &[u8],
        signature: &'sig [u8],
        declared: u64,
        limit: u64,
    ) -> Result<Document<'key, 'sig>, Error>
    where
        'key: 'sig,
    {
        self.authorize(now, expected_purpose)?;
        if declared > limit {
            return Err(Error::DocumentLimit);
        }
        if matches!(
            self.scheme,
            Scheme::Slh(SlhDsa::Sha2(Shape::S128 | Shape::F128))
        ) {
            // SHA-256's 64-bit bit count also covers R, PK.seed, PK.root,
            // 00, the context length, and at most 255 context bytes.
            let prefix =
                3 * 16 + 2 + u64::try_from(self.purpose.len()).map_err(|_| Error::Purpose)?;
            if declared > u64::MAX / 8 - prefix {
                return Err(Error::DocumentLimit);
            }
        }

        let bytes = self.key.bytes;
        let engine = match self.scheme {
            Scheme::Ml(set) => set
                .start_verify(bytes, self.purpose, signature)
                .map_err(Error::Ml)?
                .map(Engine::Ml),
            Scheme::Slh(set) => set
                .start_verify(bytes, self.purpose, signature)
                .map_err(Error::Slh)?
                .map(Engine::Slh),
        }
        .ok_or(Error::InvalidSignature)?;
        let binding = Binding {
            scheme: self.scheme,
            key: Key {
                generation: self.key.generation,
                bytes,
                valid: self.key.valid.start..self.key.valid.end,
            },
            purpose: self.purpose,
            started: now,
            declared,
        };
        Ok(Document {
            binding,
            engine,
            id: Sha3_256::new(),
            remaining: Some(declared),
        })
    }
}

impl<'key> Document<'key, '_> {
    pub(crate) fn update(&mut self, input: &[u8]) -> Result<(), Error> {
        // Every early return leaves the session terminal. An ignored overflow
        // cannot accidentally accept a signature on just the earlier prefix.
        let before = self.remaining.take().ok_or(Error::DocumentAborted)?;
        let len = u64::try_from(input.len()).map_err(|_| Error::DocumentLength)?;
        let left = before.checked_sub(len).ok_or(Error::DocumentLength)?;
        match &mut self.engine {
            Engine::Ml(state) => state.update(input).map_err(Error::Ml)?,
            Engine::Slh(state) => state.update(input).map_err(Error::Slh)?,
        }
        self.id.update(input);
        self.remaining = Some(left);
        Ok(())
    }

    pub(crate) fn finish(self) -> Result<Pending<'key>, Error> {
        match self.remaining {
            None => return Err(Error::DocumentAborted),
            Some(0) => {}
            Some(_) => return Err(Error::DocumentLength),
        }
        let valid = match self.engine {
            Engine::Ml(state) => state.finish().map_err(Error::Ml)?,
            Engine::Slh(state) => state.finish().map_err(Error::Slh)?,
        };
        if !valid {
            return Err(Error::InvalidSignature);
        }
        Ok(Pending {
            binding: self.binding,
            digest: self.id.finalize(),
        })
    }
}

impl Pending<'_> {
    pub(crate) fn accept<'slot, 'key>(
        self,
        slot: &'slot mut KeySlot<'key>,
        now: u64,
    ) -> Result<Accepted<'slot, 'key>, Error> {
        let b = self.binding;
        slot.authorize(now, b.purpose)?;
        if now < b.started {
            return Err(Error::ClockRollback);
        }
        if slot.key.generation != b.key.generation {
            return Err(Error::Generation);
        }
        if slot.scheme != b.scheme || slot.key.valid != b.key.valid || slot.key.bytes != b.key.bytes
        {
            return Err(Error::Registration);
        }
        Ok(Accepted {
            slot,
            digest: self.digest,
            len: b.declared,
        })
    }
}

impl Accepted<'_, '_> {
    pub(crate) fn digest(&self) -> &[u8; 32] {
        &self.digest
    }

    pub(crate) fn length(&self) -> u64 {
        self.len
    }

    pub(crate) fn generation(&self) -> u64 {
        self.slot.key.generation
    }
}

type Slot = KeySlot<'static>;
type Stream = Document<'static, 'static>;
type Approval = Accepted<'static, 'static>;
type Begin = fn(&mut Slot, u64, &[u8], &'static [u8], u64, u64) -> Result<Stream, Error>;
type Accept = fn(Pending<'static>, &'static mut Slot, u64) -> Result<Approval, Error>;
const _: Begin = Slot::begin_document;
const _: fn(&mut Stream, &[u8]) -> Result<(), Error> = Stream::update;
const _: fn(Stream) -> Result<Pending<'static>, Error> = Stream::finish;
const _: Accept = Pending::accept;
const _: fn(&Approval) -> &[u8; 32] = Approval::digest;
const _: fn(&Approval) -> u64 = Approval::length;
const _: fn(&Approval) -> u64 = Approval::generation;

#[cfg(test)]
#[path = "../../tests/internal/document_verification.rs"]
mod tests;
