//! One public recipient assignment. The caller selects trusted authorities,
//! durable storage and time. No secret operations.

pub(crate) mod snapshot;
pub(crate) mod sync;
pub(crate) mod update;

use super::{
    MlKem,
    exchange::PreparedKey,
    preflight::{self, KeyInput},
};
use crate::requests::Plan;
use core::ops::Range;

// Routes borrow two bounded, public labels. The parameter set is never inferred.
#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) struct Route<'a> {
    pub(crate) id: &'a [u8],
    pub(crate) purpose: &'a [u8],
    pub(crate) set: MlKem,
}

impl Route<'_> {
    fn validate(self) -> Result<(), Error> {
        for label in [self.id, self.purpose] {
            if !(1..=255).contains(&label.len()) {
                return Err(Error::Route);
            }
        }
        Ok(())
    }
}

pub(crate) struct Record {
    pub(crate) revision: u64,
    pub(crate) hash: [u8; 32],
    pub(crate) valid: Range<u64>,
    pub(crate) fresh_until: u64,
}

#[derive(Debug, Eq, PartialEq)]
pub(crate) enum Error {
    Route,
    Revision,
    Window,
    ClockRollback,
    Revoked,
    NotYetValid,
    Expired,
    Stale,
    Input(preflight::Error),
    Refresh,
    Retired,
    HistoryFull,
}

impl Record {
    fn validate(&self) -> Result<(), Error> {
        if self.revision == 0 {
            return Err(Error::Revision);
        }
        if self.fresh_until <= self.valid.start || self.fresh_until > self.valid.end {
            return Err(Error::Window);
        }
        Ok(())
    }

    fn check_time(&self, now: u64) -> Result<(), Error> {
        if now < self.valid.start {
            Err(Error::NotYetValid)
        } else if now >= self.valid.end {
            Err(Error::Expired)
        } else if now >= self.fresh_until {
            Err(Error::Stale)
        } else {
            Ok(())
        }
    }
}

pub(crate) struct Slot<'a> {
    route: Route<'a>,
    current: Record,
    revoked: bool,
    observed: u64,
    // Never evict a retired public digest to accommodate a later rotation.
    retired: [Option<[u8; 32]>; 8],
}

// The result borrows both the input bytes and the exclusive slot borrow.
// Neither accessor hands out an independently owned approval or plan.
pub(crate) struct Checked<'m> {
    key: PreparedKey<'m>,
    plan: Plan,
}

impl Checked<'_> {
    pub(crate) fn key(&self) -> &PreparedKey<'_> {
        &self.key
    }

    pub(crate) fn plan(&self) -> &Plan {
        &self.plan
    }
}

impl<'a> Slot<'a> {
    pub(crate) fn new(route: Route<'a>, current: Record) -> Result<Self, Error> {
        route.validate()?;
        current.validate()?;
        Ok(Self {
            route,
            current,
            revoked: false,
            observed: 0,
            retired: [None; 8],
        })
    }

    fn observe(&mut self, now: u64) -> Result<(), Error> {
        if now < self.observed {
            return Err(Error::ClockRollback);
        }
        // Keep trusted observations even on failed deliveries and updates.
        self.observed = now;
        Ok(())
    }

    fn check_route(&self, route: Route<'_>) -> Result<(), Error> {
        (self.route == route).then_some(()).ok_or(Error::Route)
    }

    pub(crate) fn preflight<'m>(
        &'m mut self,
        now: u64,
        route: Route<'_>,
        key: KeyInput<'m>,
        ciphertext: usize,
        shared: usize,
    ) -> Result<Checked<'m>, Error> {
        self.observe(now)?;
        self.check_route(route)?;
        if self.revoked {
            return Err(Error::Revoked);
        }
        self.current.check_time(now)?;
        let (key, plan) = self
            .route
            .set
            .preflight_encapsulation(key, &self.current.hash, ciphertext, shared)
            .map_err(Error::Input)?;
        Ok(Checked { key, plan })
    }

    pub(crate) fn revoke(&mut self, route: Route<'_>, expected: u64) -> Result<(), Error> {
        self.check_route(route)?;
        if expected != self.current.revision {
            return Err(Error::Revision);
        }
        // Disabling the current key must not depend on a working clock.
        self.revoked = true;
        Ok(())
    }

    pub(crate) fn update(
        &mut self,
        now: u64,
        route: Route<'_>,
        expected: u64,
        next: Record,
    ) -> Result<(), Error> {
        self.observe(now)?;
        self.check_route(route)?;
        if expected != self.current.revision || next.revision <= expected {
            return Err(Error::Revision);
        }
        next.validate()?;
        next.check_time(now)?;

        if next.hash == self.current.hash {
            if self.revoked {
                return Err(Error::Revoked);
            }
            if next.valid != self.current.valid || next.fresh_until <= self.current.fresh_until {
                return Err(Error::Refresh);
            }
        } else {
            if self.retired.iter().flatten().any(|hash| *hash == next.hash) {
                return Err(Error::Retired);
            }
            let free = self
                .retired
                .iter_mut()
                .find(|item| item.is_none())
                .ok_or(Error::HistoryFull)?;
            // All fallible checks precede the first change to the assignment.
            *free = Some(self.current.hash);
        }
        self.current = next;
        self.revoked = false;
        Ok(())
    }
}

// Keep the private signatures checked in non-test builds.
const _: fn(Route<'static>, Record) -> Result<Slot<'static>, Error> = Slot::new;
const _: fn(&mut Slot<'static>, Route<'_>, u64) -> Result<(), Error> = Slot::revoke;
const _: fn(&mut Slot<'static>, u64, Route<'_>, u64, Record) -> Result<(), Error> = Slot::update;
type CheckRoute = for<'m> fn(
    &'m mut Slot<'static>,
    u64,
    Route<'_>,
    KeyInput<'m>,
    usize,
    usize,
) -> Result<Checked<'m>, Error>;
const _: CheckRoute = Slot::preflight;
const _: for<'m> fn(&'m Checked<'static>) -> &'m PreparedKey<'m> = Checked::key;
const _: for<'m> fn(&'m Checked<'static>) -> &'m Plan = Checked::plan;

#[cfg(test)]
#[path = "../../../tests/internal/mlkem_directory.rs"]
mod tests;

#[cfg(test)]
#[path = "../../../tests/internal/mlkem_delivery.rs"]
mod delivery;
