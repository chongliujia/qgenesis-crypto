//! D64. The rejection itself changes the two clocks, even with unchanged
//! recipient registration and administrator generation.

use super::super::super::admin::{pair::Error, snapshot::Error as AdminError};
use super::{
    Administrator, Auth, B, Check, Error as Update, Grant, ML, MlKem, Policy, ROUTE, Route,
    Samples, decode_hex, initial, key, provision,
};
use crate::poly::mlkem::recipient::snapshot::Error as RecipientError;
use crate::sha3::sha3_256;

#[test]
fn denied_command_preserves_both_clocks() -> Check {
    let data = Samples::read()?;
    let mut slot = initial(ROUTE)?;
    let mut admin = provision(&data.pk, Grant::Install)?;
    let install = &data.install;
    let revoke = &data.revoke;
    assert_eq!(
        admin.apply(&mut slot, 121, &install.message, &install.signature),
        Ok(())
    );
    let old = admin.paired_checkpoint(&slot).map_err(|_| "before")?;
    assert_eq!(
        admin.apply(&mut slot, 123, &revoke.message, &revoke.signature),
        Err(Update::Permission)
    );
    assert_eq!(slot.state_id(), decode_hex(B)?);
    let new = admin.paired_checkpoint(&slot).map_err(|_| "after")?;
    let record = new.record();
    let (recipient, authority) = new.bytes();
    let (prior_recipient, prior_authority) = old.bytes();
    assert_ne!(recipient, prior_recipient);
    assert_ne!(authority, prior_authority);
    let (first, last) = record.split_at(32);
    assert_eq!(first, sha3_256(recipient));
    assert_eq!(last, sha3_256(authority));

    let reopen = |r: &[u8], a: &[u8]| {
        Administrator::restore_pair(ROUTE, Grant::Install, ML, key(1, &data.pk), (r, a), &record)
    };
    assert_eq!(
        reopen(prior_recipient, authority).err(),
        Some(Error::Recipient(RecipientError::Seal))
    );
    assert_eq!(
        reopen(recipient, prior_authority).err(),
        Some(Error::Administrator(AdminError::Seal))
    );
    let (mut slot, mut admin) = reopen(recipient, authority).map_err(|_| "restore")?;
    assert_eq!(
        admin.apply(&mut slot, 122, &revoke.message, &revoke.signature),
        Err(Update::Policy(Policy::ClockRollback))
    );
    assert_eq!(
        admin.rotate(122, 1, key(2, &data.pk)),
        Err(Update::Authority(Auth::ClockRollback))
    );
    assert_eq!(
        admin.apply(&mut slot, 123, &revoke.message, &revoke.signature),
        Err(Update::Permission)
    );
    assert_eq!(
        admin
            .paired_checkpoint(&slot)
            .map_err(|_| "unchanged")?
            .record(),
        record
    );
    Ok(())
}

#[test]
fn strict_pair_binding() -> Check {
    let data = Samples::read()?;
    let mut admin = provision(&data.pk, Grant::Revoke)?;
    let wrong = initial(Route {
        set: MlKem::Kem512,
        ..ROUTE
    })?;
    assert_eq!(admin.paired_checkpoint(&wrong).err(), Some(Error::Route));
    let mut slot = initial(ROUTE)?;
    // An invalid length advances only the recipient clock. Do not collapse
    // the clocks to a single time on restore.
    assert_eq!(admin.apply(&mut slot, 140, &[], &[]), Err(Update::Encoding));
    let pair = admin.paired_checkpoint(&slot).map_err(|_| "pair")?;
    let (r, a) = pair.bytes();
    let record = pair.record();
    let open = |grant, bytes: &[u8]| {
        Administrator::restore_pair(ROUTE, grant, ML, key(1, &data.pk), (r, a), bytes)
    };
    for invalid in [&record[..63], &[0; 65], &[0; 96]] {
        assert_eq!(open(Grant::Revoke, invalid).err(), Some(Error::Record));
    }
    let mut swapped = record;
    swapped.rotate_left(32);
    assert_eq!(
        open(Grant::Revoke, &swapped).err(),
        Some(Error::Recipient(RecipientError::Seal))
    );
    assert_eq!(
        open(Grant::Both, &record).err(),
        Some(Error::Administrator(AdminError::Binding))
    );
    let (mut slot, mut admin) = open(Grant::Revoke, &record).map_err(|_| "restore")?;
    assert_eq!(
        admin.rotate(120, 1, key(2, &data.pk)),
        Err(Update::Authority(Auth::SameKey))
    );
    assert_eq!(
        admin.apply(&mut slot, 139, &[], &[]),
        Err(Update::Policy(Policy::ClockRollback))
    );
    Ok(())
}
