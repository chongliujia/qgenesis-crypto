//! One local, independently authorized signer. Transitions and time are public.
//! Only the first enrollment starts with an empty retirement history.

use super::{Action, Error, KeySlot, Scheme, State, Verified, pin::Pin};

pub(crate) mod archive;
pub(crate) mod attached;
pub(crate) mod checkpoint;
pub(crate) mod document;
pub(crate) mod receipt;

impl Scheme {
    fn signature_bytes(self) -> usize {
        match self {
            Self::Ml(set) => set.signature_bytes(),
            Self::Slh(set) => set.signature_bytes(),
        }
    }
}

pub(crate) struct Registration<'a> {
    pub(crate) identity: &'a [u8],
    pub(crate) scheme: Scheme,
    pub(crate) purpose: &'a [u8],
    pub(crate) pin: Pin,
    pub(crate) der: &'a [u8],
    pub(crate) revision: u64,
}

pub(crate) struct Replacement<'a> {
    pub(crate) pin: Pin,
    pub(crate) der: &'a [u8],
}

pub(crate) struct Verifier<'a> {
    identity: &'a [u8],
    revision: u64,
    // The pin covers the full SPKI. The retirement history covers raw keys.
    pin_digest: [u8; 32],
    slot: KeySlot<'a>,
    retired: [Option<[u8; 32]>; 8],
}

impl<'a> Verifier<'a> {
    pub(crate) fn new(config: Registration<'a>) -> Result<Self, Error> {
        if !(1..=255).contains(&config.identity.len()) {
            return Err(Error::Identity);
        }
        if config.revision == 0 {
            return Err(Error::Revision);
        }
        let pin_digest = config.pin.digest;
        let slot = KeySlot::from_spki(config.scheme, config.purpose, config.pin, config.der)?;
        Ok(Self {
            identity: config.identity,
            revision: config.revision,
            pin_digest,
            slot,
            retired: [None; 8],
        })
    }

    pub(crate) fn status(&self) -> (u64, u64, State, u64) {
        let (state, observed) = self.slot.status();
        (
            self.revision,
            self.slot.configuration().1.generation,
            state,
            observed,
        )
    }

    fn check_revision(&mut self, now: u64, expected: u64, next: u64) -> Result<(), Error> {
        self.slot.observe(now)?;
        if self.revision != expected || next <= expected {
            return Err(Error::Revision);
        }
        Ok(())
    }

    pub(crate) fn change(
        &mut self,
        now: u64,
        expected_revision: u64,
        next_revision: u64,
        generation: u64,
        action: Action,
    ) -> Result<(), Error> {
        self.check_revision(now, expected_revision, next_revision)?;
        self.slot.change(generation, action)?;
        self.revision = next_revision;
        Ok(())
    }

    pub(crate) fn rotate(
        &mut self,
        now: u64,
        expected_revision: u64,
        next_revision: u64,
        generation: u64,
        replacement: Replacement<'a>,
    ) -> Result<(), Error> {
        self.check_revision(now, expected_revision, next_revision)?;
        let Replacement { pin, der } = replacement;
        let digest = pin.digest;
        self.slot
            .rotate_spki(now, generation, pin, der, &mut self.retired)?;
        self.pin_digest = digest;
        self.revision = next_revision;
        Ok(())
    }

    pub(crate) fn verify<'m>(
        &'m mut self,
        now: u64,
        purpose: &[u8],
        message: &'m [u8],
        signature: &[u8],
    ) -> Result<Verified<'m>, Error> {
        self.slot.verify(now, purpose, message, signature)
    }
}

type Signer = Verifier<'static>;
type Change = fn(&mut Signer, u64, u64, u64, u64, Action) -> Result<(), Error>;
type Rotate = fn(&mut Signer, u64, u64, u64, u64, Replacement<'static>) -> Result<(), Error>;
type Verify =
    for<'m> fn(&'m mut Signer, u64, &[u8], &'m [u8], &[u8]) -> Result<Verified<'m>, Error>;
const _: fn(Registration<'static>) -> Result<Signer, Error> = Signer::new;
const _: fn(&Signer) -> (u64, u64, State, u64) = Signer::status;
const _: Change = Signer::change;
const _: Rotate = Signer::rotate;
const _: Verify = Signer::verify;

#[cfg(test)]
#[path = "../../tests/internal/verifier_registry.rs"]
mod tests;
