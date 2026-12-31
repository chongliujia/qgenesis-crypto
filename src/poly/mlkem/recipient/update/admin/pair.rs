//! A single trusted record selects both snapshots. The caller protects and
//! replaces that record atomically, including changes to either clock.

use super::{Administrator, Grant, Key, Route, Scheme, Slot, snapshot as admin};
use crate::poly::mlkem::recipient::snapshot as recipient;

#[derive(Debug, Eq, PartialEq)]
pub(crate) enum Error {
    Route,
    Record,
    Recipient(recipient::Error),
    Administrator(admin::Error),
}

pub(crate) struct Pair {
    recipient: recipient::Snapshot,
    administrator: admin::Snapshot,
}

impl Pair {
    pub(crate) fn bytes(&self) -> (&[u8], &[u8]) {
        (self.recipient.as_bytes(), self.administrator.as_bytes())
    }

    pub(crate) fn record(&self) -> [u8; 64] {
        let mut record = [0; 64];
        let (recipient, administrator) = record.split_at_mut(32);
        recipient.copy_from_slice(&self.recipient.seal());
        administrator.copy_from_slice(&self.administrator.seal());
        record
    }
}

impl<'a> Administrator<'a> {
    pub(crate) fn paired_checkpoint(&self, slot: &Slot<'_>) -> Result<Pair, Error> {
        if self.route != slot.route {
            return Err(Error::Route);
        }
        Ok(Pair {
            recipient: slot.checkpoint(),
            administrator: self.checkpoint(),
        })
    }

    pub(crate) fn restore_pair(
        route: Route<'a>,
        grant: Grant,
        scheme: Scheme,
        key: Key<'a>,
        (recipient, administrator): (&[u8], &[u8]),
        trusted_record: &[u8],
    ) -> Result<(Slot<'a>, Self), Error> {
        let ([first, second], []) = trusted_record.as_chunks::<32>() else {
            return Err(Error::Record);
        };
        let slot = Slot::restore(route, recipient, first).map_err(Error::Recipient)?;
        let admin = Self::restore(route, grant, scheme, key, administrator, second)
            .map_err(Error::Administrator)?;
        Ok((slot, admin))
    }
}

const _: fn(&Pair) -> (&[u8], &[u8]) = Pair::bytes;
const _: fn(&Pair) -> [u8; 64] = Pair::record;
const _: fn(&Administrator<'static>, &Slot<'_>) -> Result<Pair, Error> =
    Administrator::paired_checkpoint;
type Restore = fn(
    Route<'static>,
    Grant,
    Scheme,
    Key<'static>,
    (&[u8], &[u8]),
    &[u8],
) -> Result<(Slot<'static>, Administrator<'static>), Error>;
const _: Restore = Administrator::restore_pair;
