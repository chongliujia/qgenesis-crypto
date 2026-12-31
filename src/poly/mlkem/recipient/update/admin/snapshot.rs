//! QGA1. Rebuild the binding from independently provisioned public inputs.
//! Only lifecycle data comes from the sealed bytes.

use super::{Administrator, Grant, Key, Route, Scheme};
use crate::{
    poly::{MlDsa, mlkem::recipient::snapshot::set_code},
    sha3::sha3_256,
    slh::{Shape, SlhDsa},
    verification::{Action, State},
};

const FIXED: usize = 4 + 5 + 3 * 8 + 32 + 1 + 8 + 1;
const MAX: usize = FIXED + 2 * 255 + 8 * 32;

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
    // The only writers are binding and checkpoint. The route constructor
    // bounds each label to 255 bytes and the retired array has eight slots.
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

fn scheme_code(scheme: Scheme) -> u8 {
    let shape_code = |shape| match shape {
        Shape::S128 => 1,
        Shape::F128 => 2,
        Shape::S192 => 3,
        Shape::F192 => 4,
        Shape::S256 => 5,
        Shape::F256 => 6,
    };
    match scheme {
        Scheme::Ml(MlDsa::Dsa44) => 1,
        Scheme::Ml(MlDsa::Dsa65) => 2,
        Scheme::Ml(MlDsa::Dsa87) => 3,
        Scheme::Slh(SlhDsa::Sha2(shape)) => 16 + shape_code(shape),
        Scheme::Slh(SlhDsa::Shake(shape)) => 32 + shape_code(shape),
    }
}

impl<'a> Administrator<'a> {
    fn binding(&self) -> (Snapshot, [u8; 32]) {
        let (scheme, key) = self.authority.configuration();
        let current = sha3_256(key.bytes);
        let mut out = Snapshot {
            bytes: [0; MAX],
            len: 0,
        };
        let grant = match self.grant {
            Grant::Install => 1,
            Grant::Revoke => 2,
            Grant::Both => 3,
        };
        // Both labels are nonempty and their lengths fit in one octet.
        let [id, ..] = self.route.id.len().to_le_bytes();
        let [purpose, ..] = self.route.purpose.len().to_le_bytes();
        out.append(b"QGA1");
        out.append(&[
            set_code(self.route.set),
            grant,
            scheme_code(scheme),
            id,
            purpose,
        ]);
        out.append(&key.generation.to_be_bytes());
        out.append(&key.valid.start.to_be_bytes());
        out.append(&key.valid.end.to_be_bytes());
        out.append(&current);
        out.append(self.route.id);
        out.append(self.route.purpose);
        (out, current)
    }

    pub(crate) fn checkpoint(&self) -> Snapshot {
        let (mut out, _) = self.binding();
        let (state, observed) = self.authority.status();
        out.append(&[match state {
            State::Enabled => 0,
            State::Suspended => 1,
            State::Revoked => 2,
        }]);
        out.append(&observed.to_be_bytes());
        let [count, ..] = self.retired.iter().flatten().count().to_le_bytes();
        out.append(&[count]);
        for digest in self.retired.iter().flatten() {
            out.append(digest);
        }
        out
    }

    pub(crate) fn restore(
        route: Route<'a>,
        grant: Grant,
        scheme: Scheme,
        key: Key<'a>,
        bytes: &[u8],
        trusted_seal: &[u8; 32],
    ) -> Result<Self, Error> {
        if !(FIXED + 2..=MAX).contains(&bytes.len()) {
            return Err(Error::Length);
        }
        if &sha3_256(bytes) != trusted_seal {
            return Err(Error::Seal);
        }
        let generation = key.generation;
        let start = key.valid.start;
        let mut admin = Self::new(route, grant, scheme, key).map_err(Error::Configuration)?;
        let (binding, current) = admin.binding();
        let suffix = bytes
            .strip_prefix(binding.as_bytes())
            .ok_or(Error::Binding)?;
        let (&state, rest) = suffix.split_first().ok_or(Error::Length)?;
        let (clock, rest) = rest.split_first_chunk::<8>().ok_or(Error::Length)?;
        let observed = u64::from_be_bytes(*clock);
        let (&count, history) = rest.split_first().ok_or(Error::Length)?;
        let action = match state {
            0 => None,
            1 => Some(Action::Suspend),
            2 => Some(Action::Revoke),
            _ => return Err(Error::State),
        };
        // A rotation advances the generation and observes a valid key.
        if usize::from(count) > admin.retired.len()
            || u64::from(count) >= generation
            || (count != 0 && observed < start)
        {
            return Err(Error::History);
        }
        let (hashes, tail) = history.as_chunks::<32>();
        if !tail.is_empty() || hashes.len() != usize::from(count) {
            return Err(Error::Length);
        }
        for (i, (dst, digest)) in admin.retired.iter_mut().zip(hashes).enumerate() {
            if digest == &current || hashes.split_at(i).0.contains(digest) {
                return Err(Error::History);
            }
            *dst = Some(*digest);
        }

        admin
            .authority
            .observe(observed)
            .map_err(super::Error::Authority)
            .map_err(Error::Configuration)?;
        if let Some(action) = action {
            admin
                .change(generation, action)
                .map_err(Error::Configuration)?;
        }
        Ok(admin)
    }
}

const _: fn(&Administrator<'static>) -> Snapshot = Administrator::checkpoint;
const _: fn(&Snapshot) -> &[u8] = Snapshot::as_bytes;
const _: fn(&Snapshot) -> [u8; 32] = Snapshot::seal;
type Restore = fn(
    Route<'static>,
    Grant,
    Scheme,
    Key<'static>,
    &[u8],
    &[u8; 32],
) -> Result<Administrator<'static>, Error>;
const _: Restore = Administrator::restore;
