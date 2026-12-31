//! V93. Keep the registration at acceptance separate from current authority.

use super::{Registration, Verifier, checkpoint};
use crate::sha3::{Sha3_256, sha3_256};

#[derive(Debug, Eq, PartialEq)]
pub(crate) enum Error {
    Limit,
    Seal,
    Snapshot(checkpoint::Error),
    Verification(super::Error),
}

pub(super) const MAX_MESSAGE: usize = 1_048_576;

fn bounds(message: &[u8], signature: &[u8]) -> Result<(), Error> {
    // Local archive budget and the largest supported pure signature (SLH-DSA-256f).
    if message.len() > MAX_MESSAGE || signature.len() > 49_856 {
        return Err(Error::Limit);
    }
    Ok(())
}

fn commitment(snapshot_seal: &[u8; 32], message: &[u8], signature: &[u8]) -> [u8; 32] {
    let mut hash = Sha3_256::new();
    hash.update(b"QGR1");
    hash.update(snapshot_seal);
    hash.update(&sha3_256(message));
    hash.update(&sha3_256(signature));
    hash.finalize()
}

// Tie the signer, message and signature to the last use of this result, so
// the caller can archive exactly the bytes checked under this registration.
pub(crate) struct Recorded<'a> {
    message: &'a [u8],
    signature: &'a [u8],
    snapshot: checkpoint::Snapshot,
    seal: [u8; 32],
}

impl Recorded<'_> {
    pub(crate) fn message(&self) -> &[u8] {
        self.message
    }

    pub(crate) fn signature(&self) -> &[u8] {
        self.signature
    }

    pub(crate) fn snapshot(&self) -> &checkpoint::Snapshot {
        &self.snapshot
    }

    pub(crate) fn seal(&self) -> [u8; 32] {
        self.seal
    }
}

impl Verifier<'_> {
    pub(crate) fn verify_recorded<'m>(
        &'m mut self,
        now: u64,
        purpose: &[u8],
        message: &'m [u8],
        signature: &'m [u8],
    ) -> Result<Recorded<'m>, Error> {
        // Even an over-budget delivery advances the clock. K40 permits
        // observing the same time again during the normal policy check.
        self.slot.observe(now).map_err(Error::Verification)?;
        Parts::new(message, signature)
            .ok_or(Error::Limit)?
            .verify(self, now, purpose)
            .map_err(Error::Verification)
    }
}

// Both the slice and the incremental path must pass the V93 budget before
// they can request a live receipt. The historical path never constructs one.
pub(super) struct Parts<'m> {
    message: &'m [u8],
    signature: &'m [u8],
}

impl<'m> Parts<'m> {
    pub(super) fn new(message: &'m [u8], signature: &'m [u8]) -> Option<Self> {
        bounds(message, signature).ok()?;
        Some(Self { message, signature })
    }

    pub(super) fn verify(
        self,
        verifier: &'m mut Verifier<'_>,
        now: u64,
        purpose: &[u8],
    ) -> Result<Recorded<'m>, super::Error> {
        let Self { message, signature } = self;
        verifier.verify(now, purpose, message, signature)?;
        let snapshot = verifier.checkpoint();
        let seal = commitment(&snapshot.seal(), message, signature);
        Ok(Recorded {
            message,
            signature,
            snapshot,
            seal,
        })
    }
}

// Cannot supply live authority or return a verifier for an earlier generation.
pub(crate) struct Historical<'a>(&'a [u8]);

impl<'m> Historical<'m> {
    pub(crate) fn message(&self) -> &[u8] {
        self.0
    }

    pub(super) fn into_message(self) -> &'m [u8] {
        self.0
    }
}

pub(crate) fn recheck<'m>(
    config: Registration<'_>,
    snapshot: &[u8],
    trusted_receipt: &[u8; 32],
    message: &'m [u8],
    signature: &[u8],
) -> Result<Historical<'m>, Error> {
    Bound::new(snapshot, trusted_receipt, message, signature)?.verify(config)
}

// A matched commitment alone cannot deliver a message. V97 keeps these
// borrows for an entire batch before beginning signature verification.
pub(super) struct Bound<'m, 's> {
    snapshot: &'s [u8],
    seal: [u8; 32],
    message: &'m [u8],
    signature: &'s [u8],
}

impl<'m, 's> Bound<'m, 's> {
    pub(super) fn new(
        snapshot: &'s [u8],
        trusted_receipt: &[u8; 32],
        message: &'m [u8],
        signature: &'s [u8],
    ) -> Result<Self, Error> {
        bounds(message, signature)?;
        if !checkpoint::LENGTHS.contains(&snapshot.len()) {
            return Err(Error::Snapshot(checkpoint::Error::Length));
        }
        let seal = sha3_256(snapshot);
        if &commitment(&seal, message, signature) != trusted_receipt {
            return Err(Error::Seal);
        }
        Ok(Self {
            snapshot,
            seal,
            message,
            signature,
        })
    }

    pub(super) fn verify(self, config: Registration<'_>) -> Result<Historical<'m>, Error> {
        // Only this checkpoint is covered by the independently supplied
        // receipt. Its clock is local to this one verification.
        let purpose = config.purpose;
        let mut archived =
            Verifier::restore(config, self.snapshot, &self.seal).map_err(Error::Snapshot)?;
        let observed = archived.status().3;
        archived
            .verify(observed, purpose, self.message, self.signature)
            .map_err(Error::Verification)?;
        Ok(Historical(self.message))
    }
}

type Record = for<'m> fn(
    &'m mut Verifier<'static>,
    u64,
    &[u8],
    &'m [u8],
    &'m [u8],
) -> Result<Recorded<'m>, Error>;
type Recheck = for<'m> fn(
    Registration<'_>,
    &[u8],
    &[u8; 32],
    &'m [u8],
    &[u8],
) -> Result<Historical<'m>, Error>;
const _: Record = Verifier::verify_recorded;
const _: Recheck = recheck;
const _: for<'m> fn(&'m Recorded<'static>) -> &'m [u8] = Recorded::message;
const _: for<'m> fn(&'m Recorded<'static>) -> &'m [u8] = Recorded::signature;
const _: for<'m> fn(&'m Recorded<'static>) -> &'m checkpoint::Snapshot = Recorded::snapshot;
const _: fn(&Recorded<'static>) -> [u8; 32] = Recorded::seal;
const _: for<'m> fn(&'m Historical<'static>) -> &'m [u8] = Historical::message;

#[cfg(test)]
#[path = "../../../tests/internal/verifier_receipt.rs"]
mod tests;
