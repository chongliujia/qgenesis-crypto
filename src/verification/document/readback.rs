//! R81. Check a staged public copy before rechecking the current key.

use super::{Accepted, Error, KeySlot, Pending, Sha3_256};

#[must_use]
pub(crate) struct Readback<'key> {
    pending: Pending<'key>,
    hash: Sha3_256,
    remaining: Option<u64>,
}

/// The copy matched. Current policy may still reject it.
#[must_use]
pub(crate) struct Confirmed<'key>(Pending<'key>);

impl<'key> Pending<'key> {
    pub(crate) fn readback(self) -> Readback<'key> {
        Readback {
            remaining: Some(self.binding.declared),
            pending: self,
            hash: Sha3_256::new(),
        }
    }
}

impl<'key> Readback<'key> {
    pub(crate) fn update(&mut self, part: &[u8]) -> Result<(), Error> {
        // Do not restore the counter on error. An extra byte invalidates the
        // whole copy, including any complete matching prefix.
        let before = self.remaining.take().ok_or(Error::DocumentAborted)?;
        let length = u64::try_from(part.len()).map_err(|_| Error::DocumentLength)?;
        let left = before.checked_sub(length).ok_or(Error::DocumentLength)?;
        self.hash.update(part);
        self.remaining = Some(left);
        Ok(())
    }

    pub(crate) fn finish(self) -> Result<Confirmed<'key>, Error> {
        match self.remaining {
            None => return Err(Error::DocumentAborted),
            Some(0) => {}
            Some(_) => return Err(Error::DocumentLength),
        }
        if self.hash.finalize() != self.pending.digest {
            return Err(Error::SnapshotMismatch);
        }
        Ok(Confirmed(self.pending))
    }
}

impl Confirmed<'_> {
    pub(crate) fn accept<'slot, 'key>(
        self,
        slot: &'slot mut KeySlot<'key>,
        now: u64,
    ) -> Result<Accepted<'slot, 'key>, Error> {
        self.0.accept(slot, now)
    }
}

type Check = Readback<'static>;
type Match = Confirmed<'static>;
type Accept =
    fn(Match, &'static mut KeySlot<'static>, u64) -> Result<Accepted<'static, 'static>, Error>;
const _: fn(Pending<'static>) -> Check = Pending::readback;
const _: fn(&mut Check, &[u8]) -> Result<(), Error> = Check::update;
const _: fn(Check) -> Result<Match, Error> = Check::finish;
const _: Accept = Match::accept;

#[cfg(test)]
#[path = "../../../tests/internal/document_readback.rs"]
mod tests;
