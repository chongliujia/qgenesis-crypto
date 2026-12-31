//! Purpose-bound verification of new public requests. The caller authenticates
//! the configuration, orders management operations and supplies trusted time.
//! A slot tracks one current generation in memory, never an identity or ledger.

pub(crate) mod document;
pub(crate) mod pin;
pub(crate) mod registry;
mod spki;

use crate::poly::{MlDsa, mldsa::verify::VerifyError as MlError};
use crate::slh::{SlhDsa, verify::VerifyError as SlhError};
use core::ops::Range;

#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) enum Scheme {
    Ml(MlDsa),
    Slh(SlhDsa),
}

pub(crate) struct Key<'a> {
    pub(crate) generation: u64,
    pub(crate) bytes: &'a [u8],
    pub(crate) valid: Range<u64>,
}

impl Key<'_> {
    fn validate(&self, scheme: Scheme) -> Result<(), Error> {
        if self.generation == 0 {
            return Err(Error::Generation);
        }
        if self.valid.is_empty() {
            return Err(Error::Window);
        }
        let valid = match scheme {
            Scheme::Ml(set) => set.decode_public_key(self.bytes).is_some(),
            Scheme::Slh(set) => set.decode_public_key(self.bytes).is_some(),
        };
        valid.then_some(()).ok_or(Error::PublicKey)
    }

    fn check_time(&self, now: u64) -> Result<(), Error> {
        if now < self.valid.start {
            Err(Error::NotYetValid)
        } else if now >= self.valid.end {
            Err(Error::Expired)
        } else {
            Ok(())
        }
    }
}

#[derive(Debug, Eq, PartialEq)]
pub(crate) enum Error {
    Identity,
    Revision,
    Purpose,
    Generation,
    Window,
    PublicKey,
    ClockRollback,
    NotYetValid,
    Expired,
    Suspended,
    Revoked,
    Transition,
    SameKey,
    Retired,
    HistoryFull,
    DocumentLimit,
    DocumentLength,
    DocumentAborted,
    SnapshotMismatch,
    Registration,
    InvalidSignature,
    Ml(MlError),
    Slh(SlhError),
}

pub(crate) enum Action {
    Suspend,
    Resume,
    Revoke,
}

#[derive(Clone, Copy)]
pub(crate) enum State {
    Enabled,
    Suspended,
    Revoked,
}

pub(crate) struct KeySlot<'a> {
    scheme: Scheme,
    purpose: &'a [u8],
    key: Key<'a>,
    state: State,
    last_observed: u64,
}

// Only verification can construct this result. Keep the slot exclusively borrowed
// through the last use of the verified bytes, including the consumer's checks.
pub(crate) struct Verified<'a>(&'a [u8]);

impl Verified<'_> {
    pub(crate) fn message(&self) -> &[u8] {
        self.0
    }
}

impl<'a> KeySlot<'a> {
    pub(crate) fn new(scheme: Scheme, purpose: &'a [u8], key: Key<'a>) -> Result<Self, Error> {
        if purpose.is_empty() || purpose.len() > 255 {
            return Err(Error::Purpose);
        }
        key.validate(scheme)?;
        Ok(Self {
            scheme,
            purpose,
            key,
            state: State::Enabled,
            last_observed: 0,
        })
    }

    pub(crate) fn configuration(&self) -> (Scheme, &Key<'a>) {
        (self.scheme, &self.key)
    }

    pub(crate) fn status(&self) -> (State, u64) {
        (self.state, self.last_observed)
    }

    pub(crate) fn observe(&mut self, now: u64) -> Result<(), Error> {
        if now < self.last_observed {
            return Err(Error::ClockRollback);
        }
        // Even a rejected request can establish that a validity window ended.
        self.last_observed = now;
        Ok(())
    }

    pub(crate) fn change(&mut self, generation: u64, action: Action) -> Result<(), Error> {
        if generation != self.key.generation {
            return Err(Error::Generation);
        }
        self.state = match (self.state, action) {
            (_, Action::Revoke) => State::Revoked,
            (State::Revoked, _) => return Err(Error::Revoked),
            (State::Enabled, Action::Suspend) => State::Suspended,
            (State::Suspended, Action::Resume) => State::Enabled,
            _ => return Err(Error::Transition),
        };
        Ok(())
    }

    pub(crate) fn rotate(&mut self, now: u64, expected: u64, next: Key<'a>) -> Result<(), Error> {
        self.rotate_inner(now, expected, next, None)
    }

    pub(crate) fn rotate_recording(
        &mut self,
        now: u64,
        expected: u64,
        next: Key<'a>,
        retired: &mut [Option<[u8; 32]>; 8],
    ) -> Result<(), Error> {
        self.rotate_inner(now, expected, next, Some(retired))
    }

    fn rotate_inner(
        &mut self,
        now: u64,
        expected: u64,
        next: Key<'a>,
        retired: Option<&mut [Option<[u8; 32]>; 8]>,
    ) -> Result<(), Error> {
        self.observe(now)?;
        if expected != self.key.generation || next.generation <= expected {
            return Err(Error::Generation);
        }
        next.validate(self.scheme)?;
        if next.bytes == self.key.bytes {
            return Err(Error::SameKey);
        }
        next.check_time(now)?;
        if let Some(history) = retired {
            // Both public keys now have the exact size for this scheme.
            let incoming = crate::sha3::sha3_256(next.bytes);
            if history.contains(&Some(incoming)) {
                return Err(Error::Retired);
            }
            let free = history
                .iter_mut()
                .find(|item| item.is_none())
                .ok_or(Error::HistoryFull)?;
            *free = Some(crate::sha3::sha3_256(self.key.bytes));
        }
        self.key = next;
        self.state = State::Enabled;
        Ok(())
    }

    fn authorize(&mut self, now: u64, expected_purpose: &[u8]) -> Result<(), Error> {
        self.observe(now)?;
        match self.state {
            State::Revoked => return Err(Error::Revoked),
            State::Suspended => return Err(Error::Suspended),
            State::Enabled => {}
        }
        self.key.check_time(now)?;
        if expected_purpose != self.purpose {
            return Err(Error::Purpose);
        }
        Ok(())
    }

    pub(crate) fn verify<'m>(
        &'m mut self,
        now: u64,
        expected_purpose: &[u8],
        message: &'m [u8],
        signature: &[u8],
    ) -> Result<Verified<'m>, Error> {
        self.authorize(now, expected_purpose)?;
        let key = self.key.bytes;
        let result = match self.scheme {
            Scheme::Ml(set) => set
                .verify(key, message, self.purpose, signature)
                .map_err(Error::Ml),
            Scheme::Slh(set) => set
                .verify(key, message, self.purpose, signature)
                .map_err(Error::Slh),
        };
        checked(message, result)
    }
}

fn checked(message: &[u8], result: Result<bool, Error>) -> Result<Verified<'_>, Error> {
    if result? {
        Ok(Verified(message))
    } else {
        Err(Error::InvalidSignature)
    }
}

// Pin the private contract until a reviewed library consumer uses it.
const _: fn(MlDsa) -> Scheme = Scheme::Ml;
const _: fn(SlhDsa) -> Scheme = Scheme::Slh;
const _: [Action; 3] = [Action::Suspend, Action::Resume, Action::Revoke];
const _: fn(Scheme, &'static [u8], Key<'static>) -> Result<KeySlot<'static>, Error> = KeySlot::new;
const _: fn(&mut KeySlot<'static>, u64, Action) -> Result<(), Error> = KeySlot::change;
const _: fn(&mut KeySlot<'static>, u64, u64, Key<'static>) -> Result<(), Error> = KeySlot::rotate;
type Verify = for<'m> fn(
    &'m mut KeySlot<'static>,
    u64,
    &[u8],
    &'m [u8],
    &[u8],
) -> Result<Verified<'m>, Error>;
const _: Verify = KeySlot::verify;
const _: for<'m> fn(&'m Verified<'static>) -> &'m [u8] = Verified::message;

#[cfg(test)]
#[path = "../tests/internal/verification.rs"]
mod tests;
