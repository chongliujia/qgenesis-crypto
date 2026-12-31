//! T103. The signature comes last. Keep one bounded public payload until
//! current authorization, exact length and the signature have all been checked.

use super::{Scheme, Verifier, receipt};
use crate::verification::{Error as Policy, Key};
use core::num::NonZeroUsize;

/// T105. Completion is a byte count. Only `finish` authenticates this payload.
#[must_use = "retain the unconsumed suffix or request the missing bytes"]
#[derive(Debug, Eq, PartialEq)]
pub(crate) enum Progress<'input> {
    Pending(NonZeroUsize),
    Complete(&'input [u8]),
}

#[derive(Debug, Eq, PartialEq)]
pub(crate) enum Error {
    Limit,
    Workspace,
    Length,
    Aborted,
    Verification(Policy),
}

#[must_use]
pub(crate) struct Attached<'key, 'buf> {
    identity: &'key [u8],
    revision: u64,
    started: u64,
    purpose: &'key [u8],
    scheme: Scheme,
    key: Key<'key>,
    message_bytes: usize,
    workspace: &'buf mut [u8],
    used: Option<usize>,
}

impl<'key> Verifier<'key> {
    pub(crate) fn attached_len(&self, message_bytes: usize) -> Result<usize, Error> {
        if message_bytes > receipt::MAX_MESSAGE {
            return Err(Error::Limit);
        }
        // The registered scheme, never a wire length, determines the suffix.
        message_bytes
            .checked_add(self.slot.scheme.signature_bytes())
            .ok_or(Error::Limit)
    }

    pub(crate) fn begin_attached<'buf>(
        &mut self,
        now: u64,
        purpose: &[u8],
        message_bytes: usize,
        workspace: &'buf mut [u8],
    ) -> Result<Attached<'key, 'buf>, Error> {
        self.slot
            .authorize(now, purpose)
            .map_err(Error::Verification)?;
        let total = self.attached_len(message_bytes)?;
        let (scheme, key) = self.slot.configuration();
        Ok(Attached {
            identity: self.identity,
            revision: self.revision,
            started: now,
            purpose: self.slot.purpose,
            scheme,
            // Keep the registration mutable for management during delivery.
            // Borrow the raw public key, copying only generation and endpoints.
            key: Key {
                generation: key.generation,
                valid: key.valid.clone(),
                bytes: key.bytes,
            },
            message_bytes,
            workspace: workspace.get_mut(..total).ok_or(Error::Workspace)?,
            used: Some(0),
        })
    }
}

impl<'buf> Attached<'_, 'buf> {
    pub(crate) fn remaining(&self) -> Result<usize, Error> {
        // Only a successful bounded copy advances used.
        Ok(self.workspace.len() - self.used.ok_or(Error::Aborted)?)
    }

    pub(crate) fn update(&mut self, part: &[u8]) -> Result<(), Error> {
        // Take before checking. Even an ignored error after the last byte
        // permanently invalidates this attempt, with no partial write.
        let start = self.used.take().ok_or(Error::Aborted)?;
        let end = start.checked_add(part.len()).ok_or(Error::Length)?;
        self.workspace
            .get_mut(start..end)
            .ok_or(Error::Length)?
            .copy_from_slice(part);
        self.used = Some(end);
        Ok(())
    }

    /// Accept only this payload's prefix. On completion the rest borrows
    /// the caller's input, even if this session was already full.
    pub(crate) fn feed<'input>(&mut self, bytes: &'input [u8]) -> Result<Progress<'input>, Error> {
        let missing = self.remaining()?;
        let take = missing.min(bytes.len());
        // The minimum bounds both the slice split and the subtraction.
        let (part, rest) = bytes.split_at(take);
        self.update(part)?;
        Ok(match NonZeroUsize::new(missing - take) {
            Some(left) => Progress::Pending(left),
            None => Progress::Complete(rest),
        })
    }

    fn matches(&self, signer: &Verifier<'_>) -> Result<(), Policy> {
        if self.identity != signer.identity {
            return Err(Policy::Identity);
        }
        if self.revision != signer.revision {
            return Err(Policy::Revision);
        }
        let (scheme, key) = signer.slot.configuration();
        if self.key.generation != key.generation {
            return Err(Policy::Generation);
        }
        if self.scheme != scheme
            || self.key.valid != key.valid
            || self.key.bytes != key.bytes
            || self.purpose != signer.slot.purpose
        {
            return Err(Policy::Registration);
        }
        Ok(())
    }

    pub(crate) fn finish<'m>(
        self,
        signer: &'m mut Verifier<'_>,
        now: u64,
    ) -> Result<receipt::Recorded<'m>, Error>
    where
        'buf: 'm,
    {
        signer.slot.observe(now).map_err(Error::Verification)?;
        if now < self.started {
            return Err(Error::Verification(Policy::ClockRollback));
        }
        if self.remaining()? != 0 {
            return Err(Error::Length);
        }
        self.matches(signer).map_err(Error::Verification)?;
        let (body, signature) = self
            .workspace
            .split_at_checked(self.message_bytes)
            .ok_or(Error::Length)?;
        receipt::Parts::new(body, signature)
            .ok_or(Error::Limit)?
            .verify(signer, now, self.purpose)
            .map_err(Error::Verification)
    }
}

type Session = Attached<'static, 'static>;
type Signer = Verifier<'static>;
type Begin = fn(&mut Signer, u64, &[u8], usize, &'static mut [u8]) -> Result<Session, Error>;
type Finish = fn(Session, &'static mut Signer, u64) -> Result<receipt::Recorded<'static>, Error>;
const _: fn(&Signer, usize) -> Result<usize, Error> = Signer::attached_len;
const _: Begin = Signer::begin_attached;
const _: fn(&Session) -> Result<usize, Error> = Session::remaining;
const _: fn(&mut Session, &[u8]) -> Result<(), Error> = Session::update;
const _: for<'i> fn(&mut Session, &'i [u8]) -> Result<Progress<'i>, Error> = Session::feed;
const _: Finish = Session::finish;

#[cfg(test)]
#[path = "../../../tests/internal/attached.rs"]
mod tests;
