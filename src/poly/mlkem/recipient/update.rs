//! Verify a public directory command against an independently assigned
//! authority. Read fields only from the authenticated bytes.

pub(crate) mod admin;

use super::{Error as Policy, Record, Slot};
use crate::verification::{self, KeySlot};
use admin::Grant;

const CONTEXT: &[u8] = b"QGX/DIR/v1";
const REVOKE_LEN: usize = 45;
const INSTALL_LEN: usize = REVOKE_LEN + 64;

#[derive(Debug, Eq, PartialEq)]
pub(crate) enum Error {
    Authority(verification::Error),
    Encoding,
    Parent,
    AlreadyRevoked,
    Permission,
    Policy(Policy),
}

struct Command {
    parent: [u8; 32],
    expected: u64,
    change: Change,
}

enum Change {
    Install(Record),
    Revoke,
}

impl Command {
    fn check_parent(&self, slot: &Slot<'_>) -> Result<(), Error> {
        if self.parent != slot.state_id() {
            return Err(Error::Parent);
        }
        if self.expected != slot.current.revision {
            return Err(Error::Policy(Policy::Revision));
        }
        if slot.revoked && matches!(self.change, Change::Revoke) {
            return Err(Error::AlreadyRevoked);
        }
        Ok(())
    }
}

// Advance only after the entire field is available. Public fixed-width
// fields are copied, never interpreted using native alignment or byte order.
fn take<const N: usize>(bytes: &mut &[u8]) -> Result<[u8; N], Error> {
    let (field, rest) = bytes.split_first_chunk().ok_or(Error::Encoding)?;
    *bytes = rest;
    Ok(*field)
}

fn parse(message: &[u8]) -> Result<Command, Error> {
    let [b'Q', b'G', b'U', b'1', tag, rest @ ..] = message else {
        return Err(Error::Encoding);
    };
    let mut fields = rest;
    let parent = take(&mut fields)?;
    let expected = u64::from_be_bytes(take(&mut fields)?);
    let change = match tag {
        1 => Change::Install(Record {
            revision: u64::from_be_bytes(take(&mut fields)?),
            valid: u64::from_be_bytes(take(&mut fields)?)..u64::from_be_bytes(take(&mut fields)?),
            fresh_until: u64::from_be_bytes(take(&mut fields)?),
            hash: take(&mut fields)?,
        }),
        2 => Change::Revoke,
        _ => return Err(Error::Encoding),
    };
    if !fields.is_empty() {
        return Err(Error::Encoding);
    }
    Ok(Command {
        parent,
        expected,
        change,
    })
}

impl Slot<'_> {
    fn apply_signed(
        &mut self,
        now: u64,
        authority: &mut KeySlot<'_>,
        grant: Grant,
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), Error> {
        self.observe(now).map_err(Error::Policy)?;
        if !matches!(message.len(), REVOKE_LEN | INSTALL_LEN) {
            return Err(Error::Encoding);
        }
        let verified = authority
            .verify(now, CONTEXT, message, signature)
            .map_err(Error::Authority)?;
        let command = parse(verified.message())?;
        if !grant.permits(&command.change) {
            return Err(Error::Permission);
        }
        command.check_parent(self)?;
        match command.change {
            Change::Install(next) => self.update(now, self.route, command.expected, next),
            Change::Revoke => self.revoke(self.route, command.expected),
        }
        .map_err(Error::Policy)
    }
}

#[cfg(test)]
#[path = "../../../../tests/internal/mlkem_updates.rs"]
mod tests;
