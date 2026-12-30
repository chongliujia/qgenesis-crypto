//! Bounded recovery with a trusted per-device seal. A peer summary is
//! advisory only and never selects a key, trust anchor, or recovery image.

use super::{Route, Slot};

#[derive(Debug, Eq, PartialEq)]
pub(crate) struct RecoveryError;

#[derive(Debug, Eq, PartialEq)]
pub(crate) enum Comparison {
    Behind,
    Ahead,
    Aligned,
    Different,
}

pub(crate) struct Summary {
    pub(crate) revision: u64,
    pub(crate) state_id: [u8; 32],
}

impl Summary {
    pub(crate) fn compare(&self, peer: &Self) -> Comparison {
        use core::cmp::Ordering;
        match self.revision.cmp(&peer.revision) {
            Ordering::Less => Comparison::Behind,
            Ordering::Greater => Comparison::Ahead,
            Ordering::Equal if self.state_id == peer.state_id => Comparison::Aligned,
            Ordering::Equal => Comparison::Different,
        }
    }
}

impl<'a> Slot<'a> {
    pub(crate) fn summary(&self) -> Summary {
        Summary {
            revision: self.current.revision,
            state_id: self.state_id(),
        }
    }

    pub(crate) fn recover(
        route: Route<'a>,
        copies: [&[u8]; 2],
        trusted_seal: &[u8; 32],
    ) -> Result<Self, RecoveryError> {
        // Never choose a file based on its version, name or timestamp.
        copies
            .into_iter()
            .find_map(|bytes| Self::restore(route, bytes, trusted_seal).ok())
            .ok_or(RecoveryError)
    }
}

const _: fn(&Summary, &Summary) -> Comparison = Summary::compare;
const _: fn(&Slot<'static>) -> Summary = Slot::summary;
type Recover = fn(Route<'static>, [&[u8]; 2], &[u8; 32]) -> Result<Slot<'static>, RecoveryError>;
const _: Recover = Slot::recover;

#[cfg(test)]
#[path = "../../../../tests/internal/mlkem_recovery.rs"]
mod recovery;

#[cfg(test)]
#[path = "../../../../tests/internal/mlkem_commit.rs"]
mod commit;
