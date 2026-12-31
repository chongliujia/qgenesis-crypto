//! Signed delivery of a public fixture to a single synthetic account pair.
//! The account owner supplies the binding. A packet supplies only body and signature.

#[path = "transfer_recovery.rs"]
mod recovery;

use super::ledger::{Body, Reject, apply, fields};
use super::transfer_signatures::{CONTEXT, Sample, samples, transfer};
use crate::poly::MlDsa::Dsa65;
use crate::slh::{Shape::S128, SlhDsa::Shake};
use crate::verification::{Action, Error, Key, KeySlot, Scheme, Verified};

const INITIAL: [u64; 3] = [2000, 300, 7];
const COMMITTED: [u64; 3] = [750, 1550, 8];

#[derive(Debug, Eq, PartialEq)]
enum Failure {
    Verification(Error),
    Routing,
    Ledger(Reject),
}

struct Accounts<'a> {
    slot: KeySlot<'a>,
    route: [u8; 98],
    state: [u64; 3],
}

impl<'a> Accounts<'a> {
    fn fixture(scheme: Scheme, bytes: &'a [u8]) -> Result<Self, &'static str> {
        let slot = KeySlot::new(
            scheme,
            CONTEXT,
            Key {
                generation: 4,
                bytes,
                valid: 10..30,
            },
        )
        .map_err(|_| "invalid initial configuration")?;
        Ok(Self::with_slot(slot))
    }

    fn with_slot(slot: KeySlot<'a>) -> Self {
        // Trusted configuration, independent of the delivered body.
        let mut route = [0; 98];
        route[..2].copy_from_slice(&[1, 0]);
        route[2..34].fill(0x11);
        route[34..66].fill(0x22);
        route[66..98].fill(0x33);
        Self {
            slot,
            route,
            state: INITIAL,
        }
    }

    fn deliver(&mut self, now: u64, body: &Body, signature: &[u8]) -> Result<(), Failure> {
        let verified = self
            .slot
            .verify(now, CONTEXT, body, signature)
            .map_err(Failure::Verification)?;
        Self::commit(&verified, &self.route, &mut self.state)
    }

    #[track_caller]
    fn assert_rejected(&mut self, now: u64, body: &Body, signature: &[u8], reason: Failure) {
        let before = self.state;
        assert_eq!(self.deliver(now, body, signature), Err(reason));
        assert_eq!(self.state, before);
    }

    fn commit(
        verified: &Verified<'_>,
        route: &[u8; 98],
        state: &mut [u64; 3],
    ) -> Result<(), Failure> {
        let body: &Body = verified
            .message()
            .try_into()
            .map_err(|_| Failure::Routing)?;
        if !body.starts_with(route) {
            return Err(Failure::Routing);
        }
        let transfer = fields(body).map_err(|_| Failure::Routing)?;
        apply(state, transfer).map_err(Failure::Ledger)
    }
}

fn deliveries<const K: usize, const S: usize>(
    scheme: Scheme,
    [a, b]: &[Sample<K, S>; 2],
) -> Result<(), &'static str> {
    let body = transfer();
    let mut accounts = Accounts::fixture(scheme, &a.key)?;

    let invalid = || Failure::Verification(Error::InvalidSignature);
    accounts.assert_rejected(10, &body, &b.signature, invalid());
    let mut wrong_amount = body;
    wrong_amount[98] ^= 1;
    accounts.assert_rejected(11, &wrong_amount, &a.signature, invalid());
    accounts.route[34] ^= 1;
    accounts.assert_rejected(12, &body, &a.signature, Failure::Routing);
    accounts.route[34] ^= 1;
    assert_eq!(accounts.slot.change(4, Action::Suspend), Ok(()));
    accounts.assert_rejected(
        13,
        &body,
        &a.signature,
        Failure::Verification(Error::Suspended),
    );
    assert_eq!(accounts.state, INITIAL);

    assert_eq!(accounts.slot.change(4, Action::Resume), Ok(()));
    assert_eq!(accounts.deliver(14, &body, &a.signature), Ok(()));
    assert_eq!(accounts.state, COMMITTED);
    let duplicate = || Failure::Ledger(Reject::Sequence);
    accounts.assert_rejected(15, &body, &a.signature, duplicate());

    // Still inside A's time window. Only B can now reach the account checks.
    let next = Key {
        generation: 5,
        bytes: &b.key,
        valid: 20..40,
    };
    assert_eq!(accounts.slot.rotate(20, 4, next), Ok(()));
    accounts.assert_rejected(20, &body, &a.signature, invalid());
    accounts.assert_rejected(20, &body, &b.signature, duplicate());
    assert_eq!(accounts.state, COMMITTED);
    Ok(())
}

#[test]
fn ml_dsa_rotation_preserves_sequence() -> Result<(), &'static str> {
    deliveries(Scheme::Ml(Dsa65), &samples::<1952, 3309>(1, "ML-DSA-65")?)
}

#[test]
fn slh_dsa_rotation_preserves_sequence() -> Result<(), &'static str> {
    deliveries(
        Scheme::Slh(Shake(S128)),
        &samples::<32, 7856>(9, "SLH-DSA-SHAKE-128s")?,
    )
}

#[test]
fn valid_signature_does_not_override_accounts() -> Result<(), &'static str> {
    let [a, _] = samples::<1952, 3309>(1, "ML-DSA-65")?;
    let body = transfer();
    // Keep the signed bytes intact. Vary trusted local configuration instead.
    for index in [0, 1, 2, 33, 34, 65, 66, 97] {
        let mut accounts = Accounts::fixture(Scheme::Ml(Dsa65), &a.key)?;
        *accounts
            .route
            .get_mut(index)
            .ok_or("invalid route offset")? ^= 1;
        accounts.assert_rejected(10, &body, &a.signature, Failure::Routing);
    }
    let mut accounts = Accounts::fixture(Scheme::Ml(Dsa65), &a.key)?;
    for (before, reason) in [
        ([1249, 300, 7], Reject::Funds),
        ([2000, u64::MAX - 1249, 7], Reject::CreditOverflow),
        ([2000, 300, 6], Reject::Sequence),
    ] {
        accounts.state = before;
        accounts.assert_rejected(10, &body, &a.signature, Failure::Ledger(reason));
    }
    Ok(())
}
