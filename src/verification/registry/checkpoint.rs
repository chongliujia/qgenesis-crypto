//! QGV1. Restore a public verifier against an independently trusted latest seal.

use super::{Registration, Verifier};
use crate::{sha3::sha3_256, verification::State};

const FIXED: usize = 4 + 2 + 4 * 8 + 32 + 1 + 8 + 1;
const MAX: usize = FIXED + 2 * 255 + 8 * 32;
pub(super) const LENGTHS: core::ops::RangeInclusive<usize> = FIXED + 2..=MAX;

// V90.2. The sum is at most 846 after checking the three one-byte fields.
pub(super) fn encoded_len(config: &Registration<'_>, retired: usize) -> Option<usize> {
    let i = config.identity.len();
    let p = config.purpose.len();
    if !(1..=255).contains(&i) || !(1..=255).contains(&p) || retired > 8 {
        return None;
    }
    Some(FIXED + i + p + 32 * retired)
}

#[derive(Debug, Eq, PartialEq)]
pub(crate) enum Error {
    Length,
    Seal,
    Configuration(super::Error),
    Binding,
    State,
    History,
}

pub(crate) struct Snapshot {
    bytes: [u8; MAX],
    len: usize,
}

impl Snapshot {
    // Private writers append FIXED bytes, two validated labels of at most
    // 255 bytes each and at most eight 32-byte retirement records.
    fn append(&mut self, field: &[u8]) {
        self.bytes
            .split_at_mut(self.len)
            .1
            .split_at_mut(field.len())
            .0
            .copy_from_slice(field);
        self.len += field.len();
    }

    pub(crate) fn as_bytes(&self) -> &[u8] {
        self.bytes.split_at(self.len).0
    }

    pub(crate) fn seal(&self) -> [u8; 32] {
        sha3_256(self.as_bytes())
    }
}

impl<'a> Verifier<'a> {
    fn binding(&self) -> Snapshot {
        let mut out = Snapshot {
            bytes: [0; MAX],
            len: 0,
        };
        let (_, key) = self.slot.configuration();
        // Both labels have length 1..=255. Only the low byte can be nonzero.
        let [identity, ..] = self.identity.len().to_le_bytes();
        let [purpose, ..] = self.slot.purpose.len().to_le_bytes();
        out.append(b"QGV1");
        out.append(&[identity, purpose]);
        out.append(&self.revision.to_be_bytes());
        out.append(&key.generation.to_be_bytes());
        out.append(&key.valid.start.to_be_bytes());
        out.append(&key.valid.end.to_be_bytes());
        out.append(&self.pin_digest);
        out.append(self.identity);
        out.append(self.slot.purpose);
        out
    }

    pub(crate) fn checkpoint(&self) -> Snapshot {
        let mut out = self.binding();
        let (state, observed) = self.slot.status();
        out.append(&[match state {
            State::Enabled => 0,
            State::Suspended => 1,
            State::Revoked => 2,
        }]);
        out.append(&observed.to_be_bytes());
        // The array has just eight slots.
        let [count, ..] = self.retired.iter().flatten().count().to_le_bytes();
        out.append(&[count]);
        for digest in self.retired.iter().flatten() {
            out.append(digest);
        }
        out
    }

    pub(crate) fn restore(
        config: Registration<'a>,
        bytes: &[u8],
        trusted_seal: &[u8; 32],
    ) -> Result<Self, Error> {
        if !LENGTHS.contains(&bytes.len()) {
            return Err(Error::Length);
        }
        if &sha3_256(bytes) != trusted_seal {
            return Err(Error::Seal);
        }
        let mut verifier = Self::new(config).map_err(Error::Configuration)?;
        let tail = bytes
            .strip_prefix(verifier.binding().as_bytes())
            .ok_or(Error::Binding)?;
        let (&code, rest) = tail.split_first().ok_or(Error::Length)?;
        let (clock, rest) = rest.split_first_chunk::<8>().ok_or(Error::Length)?;
        let (&count, history) = rest.split_first().ok_or(Error::Length)?;
        let state = match code {
            0 => State::Enabled,
            1 => State::Suspended,
            2 => State::Revoked,
            _ => return Err(Error::State),
        };
        let observed = u64::from_be_bytes(*clock);
        let (_, key) = verifier.slot.configuration();
        // Each rotation advances both numbers and enables the incoming key.
        // Ending suspended or revoked costs at least one more revision.
        // The count is one octet, so even malformed count + 1 fits u64.
        if usize::from(count) > verifier.retired.len()
            || key.generation <= u64::from(count)
            || verifier.revision <= u64::from(count) + u64::from(code != 0)
            || (count != 0 && observed < key.valid.start)
        {
            return Err(Error::History);
        }
        let (entries, extra) = history.as_chunks::<32>();
        if !extra.is_empty() || entries.len() != usize::from(count) {
            return Err(Error::Length);
        }
        let raw = sha3_256(key.bytes);
        for (i, (slot, entry)) in verifier.retired.iter_mut().zip(entries).enumerate() {
            if *entry == raw || entries.split_at(i).0.contains(entry) {
                return Err(Error::History);
            }
            *slot = Some(*entry);
        }
        // Restore the validated state without issuing a new management command.
        verifier.slot.state = state;
        verifier.slot.last_observed = observed;
        Ok(verifier)
    }
}

type Restore = fn(Registration<'static>, &[u8], &[u8; 32]) -> Result<Verifier<'static>, Error>;
const _: Restore = Verifier::restore;
const _: fn(&Verifier<'static>) -> Snapshot = Verifier::checkpoint;
const _: fn(&Snapshot) -> &[u8] = Snapshot::as_bytes;
const _: fn(&Snapshot) -> [u8; 32] = Snapshot::seal;

#[cfg(test)]
#[path = "../../../tests/internal/verifier_checkpoint.rs"]
mod tests;
