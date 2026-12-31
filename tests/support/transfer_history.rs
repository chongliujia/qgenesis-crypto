//! H75. Bounded public receipts for one synthetic route. The caller must verify
//! the signature on every delivery, including retries, before invoking this model.

use super::ledger::{self, Body, apply, fields};

const INITIAL: [u64; 3] = [2000, 300, 7];

#[derive(Debug, Eq, PartialEq)]
pub(crate) enum Outcome {
    Applied([u64; 3]),
    Duplicate([u64; 3]),
}

#[derive(Debug, Eq, PartialEq)]
pub(crate) enum Reject {
    Routing,
    Stale,
    Gap,
    Conflict,
    Full,
    Zero,
    Funds,
    Overflow,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct Receipt {
    body: Body,
    after: [u64; 3],
}

// H106 stages one bounded, public candidate per batch. No verifier is copied.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct History {
    state: [u64; 3],
    receipts: [Option<Receipt>; 3],
}

impl History {
    pub(crate) fn new() -> Self {
        Self {
            state: INITIAL,
            receipts: [const { None }; 3],
        }
    }

    pub(crate) fn state(&self) -> [u64; 3] {
        self.state
    }

    pub(crate) fn apply_verified(&mut self, body: &Body) -> Result<Outcome, Reject> {
        // F01's route is trusted configuration, independent of the claimed signer.
        if body[..2] != [1, 0]
            || body[2..34] != [0x11; 32]
            || body[34..66] != [0x22; 32]
            || body[66..98] != [0x33; 32]
        {
            return Err(Reject::Routing);
        }
        let transfer = fields(body).map_err(|_| Reject::Routing)?;
        let sequence = transfer.1;
        let offset = sequence.checked_sub(INITIAL[2]).ok_or(Reject::Stale)?;
        if sequence > self.state[2] {
            return Err(Reject::Gap);
        }
        // The only way to advance state[2] is to fill the next slot. After
        // rejecting gaps the offset cannot exceed the array's length.
        let index = usize::try_from(offset).map_err(|_| Reject::Overflow)?;
        let entry = self.receipts.get_mut(index).ok_or(Reject::Full)?;
        if let Some(prior) = entry {
            return if prior.body == *body {
                Ok(Outcome::Duplicate(prior.after))
            } else {
                Err(Reject::Conflict)
            };
        }

        let mut after = self.state;
        apply(&mut after, transfer).map_err(|reason| match reason {
            ledger::Reject::Sequence => Reject::Stale,
            ledger::Reject::Zero => Reject::Zero,
            ledger::Reject::Funds => Reject::Funds,
            ledger::Reject::CreditOverflow | ledger::Reject::SequenceOverflow => Reject::Overflow,
        })?;
        *entry = Some(Receipt { body: *body, after });
        self.state = after;
        Ok(Outcome::Applied(after))
    }
}
