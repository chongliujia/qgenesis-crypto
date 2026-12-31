//! Public slot state. The caller must keep the latest seal separately in
//! rollback-resistant storage bound to this slot and device.

use super::{MlKem, Record, Route, Slot};
use crate::sha3::sha3_256;

const LOCAL: usize = 4 + 8;
const FIXED: usize = LOCAL + 4 + 5 + 4 * 8 + 32;
const MAX: usize = FIXED + 2 * 255 + 8 * 32;

#[derive(Debug, Eq, PartialEq)]
pub(crate) enum Error {
    Length,
    Seal,
    Format,
    Route,
    Record,
    History,
}

pub(crate) struct Snapshot {
    bytes: [u8; MAX],
    len: usize,
}

impl Snapshot {
    // Only checkpoint writes here. Slot construction bounds both labels to
    // 255 bytes, and a slot holds at most eight retired digests.
    fn append(&mut self, field: &[u8]) {
        let tail = self.bytes.split_at_mut(self.len).1;
        tail.split_at_mut(field.len()).0.copy_from_slice(field);
        self.len += field.len();
    }

    pub(crate) fn as_bytes(&self) -> &[u8] {
        self.bytes.split_at(self.len).0
    }

    pub(crate) fn seal(&self) -> [u8; 32] {
        sha3_256(self.as_bytes())
    }
}

pub(super) fn set_code(set: MlKem) -> u8 {
    match set {
        MlKem::Kem512 => 1,
        MlKem::Kem768 => 2,
        MlKem::Kem1024 => 3,
    }
}

fn take<const N: usize>(input: &mut &[u8]) -> Result<[u8; N], Error> {
    let (field, rest) = input.split_first_chunk().ok_or(Error::Length)?;
    *input = rest;
    Ok(*field)
}

impl<'a> Slot<'a> {
    pub(crate) fn checkpoint(&self) -> Snapshot {
        let mut out = Snapshot {
            bytes: [0; MAX],
            len: 0,
        };
        out.append(b"QGS1");
        out.append(&self.observed.to_be_bytes());
        out.append(b"QGD1");
        // All three lengths fit in one octet by the slot invariants above.
        let [id, ..] = self.route.id.len().to_le_bytes();
        let [purpose, ..] = self.route.purpose.len().to_le_bytes();
        let [count, ..] = self.retired.iter().flatten().count().to_le_bytes();
        out.append(&[
            set_code(self.route.set),
            id,
            purpose,
            u8::from(self.revoked),
            count,
        ]);
        let current = &self.current;
        out.append(&current.revision.to_be_bytes());
        out.append(&current.valid.start.to_be_bytes());
        out.append(&current.valid.end.to_be_bytes());
        out.append(&current.fresh_until.to_be_bytes());
        out.append(&current.hash);
        out.append(self.route.id);
        out.append(self.route.purpose);
        for hash in self.retired.iter().flatten() {
            out.append(hash);
        }
        out
    }

    pub(crate) fn state_id(&self) -> [u8; 32] {
        // Only the local envelope and observed clock differ across devices.
        sha3_256(self.checkpoint().as_bytes().split_at(LOCAL).1)
    }

    pub(crate) fn restore(
        route: Route<'a>,
        bytes: &[u8],
        trusted_seal: &[u8; 32],
    ) -> Result<Self, Error> {
        if !(FIXED + 2..=MAX).contains(&bytes.len()) {
            return Err(Error::Length);
        }
        if &sha3_256(bytes) != trusted_seal {
            return Err(Error::Seal);
        }
        let mut input = bytes;
        let outer = take::<4>(&mut input)?;
        let observed = u64::from_be_bytes(take(&mut input)?);
        let inner = take::<4>(&mut input)?;
        let [set, id, purpose, revoked, count] = take(&mut input)?;
        if outer != *b"QGS1" || inner != *b"QGD1" || revoked > 1 {
            return Err(Error::Format);
        }
        let current = Record {
            revision: u64::from_be_bytes(take(&mut input)?),
            valid: u64::from_be_bytes(take(&mut input)?)..u64::from_be_bytes(take(&mut input)?),
            fresh_until: u64::from_be_bytes(take(&mut input)?),
            hash: take(&mut input)?,
        };
        if set != set_code(route.set)
            || id == 0
            || purpose == 0
            || usize::from(id) != route.id.len()
            || usize::from(purpose) != route.purpose.len()
        {
            return Err(Error::Route);
        }
        let history = input
            .strip_prefix(route.id)
            .and_then(|rest| rest.strip_prefix(route.purpose))
            .ok_or(Error::Route)?;
        let mut slot = Self::new(route, current).map_err(|_| Error::Record)?;
        // Each rotation advanced the revision and observed a valid start.
        if usize::from(count) > slot.retired.len()
            || u64::from(count) >= slot.current.revision
            || (count != 0 && observed < slot.current.valid.start)
        {
            return Err(Error::History);
        }
        let (hashes, tail) = history.as_chunks::<32>();
        if !tail.is_empty() || hashes.len() != usize::from(count) {
            return Err(Error::Length);
        }
        for (i, (dst, hash)) in slot.retired.iter_mut().zip(hashes).enumerate() {
            if hash == &slot.current.hash || hashes.split_at(i).0.contains(hash) {
                return Err(Error::History);
            }
            *dst = Some(*hash);
        }
        slot.observed = observed;
        slot.revoked = revoked == 1;
        Ok(slot)
    }
}

const _: fn(&Slot<'static>) -> Snapshot = Slot::checkpoint;
const _: fn(&Slot<'static>) -> [u8; 32] = Slot::state_id;
const _: fn(&Snapshot) -> &[u8] = Snapshot::as_bytes;
const _: fn(&Snapshot) -> [u8; 32] = Snapshot::seal;
type Restore = fn(Route<'static>, &[u8], &[u8; 32]) -> Result<Slot<'static>, Error>;
const _: Restore = Slot::restore;

#[cfg(test)]
#[path = "../../../../tests/internal/mlkem_snapshot.rs"]
mod tests;
