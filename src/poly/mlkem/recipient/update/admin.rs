//! Independently provisioned directory authority. Its route, algorithm and
//! permitted actions stay fixed when the administrator changes keys.

pub(crate) mod pair;
pub(crate) mod snapshot;

use super::{CONTEXT, Change, Error, Slot};
use crate::{
    poly::mlkem::recipient::Route,
    verification::{Action, Key, KeySlot, Scheme},
};

#[derive(Clone, Copy)]
pub(crate) enum Grant {
    Install,
    Revoke,
    Both,
}

impl Grant {
    pub(super) fn permits(self, change: &Change) -> bool {
        matches!(
            (self, change),
            (Self::Install, Change::Install(_)) | (Self::Revoke, Change::Revoke) | (Self::Both, _)
        )
    }
}

pub(crate) struct Administrator<'a> {
    route: Route<'a>,
    grant: Grant,
    authority: KeySlot<'a>,
    retired: [Option<[u8; 32]>; 8],
}

impl<'a> Administrator<'a> {
    pub(crate) fn new(
        route: Route<'a>,
        grant: Grant,
        scheme: Scheme,
        key: Key<'a>,
    ) -> Result<Self, Error> {
        route.validate().map_err(Error::Policy)?;
        let authority = KeySlot::new(scheme, CONTEXT, key).map_err(Error::Authority)?;
        Ok(Self {
            route,
            grant,
            authority,
            retired: [None; 8],
        })
    }

    pub(crate) fn change(&mut self, expected: u64, action: Action) -> Result<(), Error> {
        self.authority
            .change(expected, action)
            .map_err(Error::Authority)
    }

    pub(crate) fn rotate(&mut self, now: u64, expected: u64, key: Key<'a>) -> Result<(), Error> {
        self.authority
            .rotate_recording(now, expected, key, &mut self.retired)
            .map_err(Error::Authority)
    }

    pub(crate) fn apply(
        &mut self,
        slot: &mut Slot<'_>,
        now: u64,
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), Error> {
        if self.route != slot.route {
            // Preserve the same trusted-time rule even for a misrouted command.
            slot.observe(now).map_err(Error::Policy)?;
            return Err(Error::Policy(super::Policy::Route));
        }
        slot.apply_signed(now, &mut self.authority, self.grant, message, signature)
    }
}

const _: [Grant; 3] = [Grant::Install, Grant::Revoke, Grant::Both];
type Admin = Administrator<'static>;
type New = fn(Route<'static>, Grant, Scheme, Key<'static>) -> Result<Admin, Error>;
type Apply = fn(&mut Admin, &mut Slot<'_>, u64, &[u8], &[u8]) -> Result<(), Error>;
const _: New = Administrator::new;
const _: Apply = Administrator::apply;
const _: fn(&mut Admin, u64, Action) -> Result<(), Error> = Administrator::change;
const _: fn(&mut Admin, u64, u64, Key<'static>) -> Result<(), Error> = Administrator::rotate;
