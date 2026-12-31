//! D64. A reader must find both snapshots in one committed candidate.
//! Synthetic administrator keys, no signature or secret operations.

use super::super::ROUTE;
use super::{Copies, File, Fixture, images, io, read_seal, wait_for};
use crate::{
    poly::{
        MlDsa,
        mlkem::recipient::update::{
            Error,
            admin::{Administrator, Grant, pair::Pair},
        },
    },
    verification::{Action, Error as Authority, Key, Scheme},
};

const ACTIVE_PAIR: i32 = 76;
const REVOKED_PAIR: i32 = 77;
const NO_PAIR: i32 = 78;
const SCHEME: Scheme = Scheme::Ml(MlDsa::Dsa65);

fn key() -> Key<'static> {
    Key {
        generation: 1,
        bytes: &[0xab; 1952],
        valid: 90..250,
    }
}

fn stage(files: &Copies, names: (&str, &str), pair: &Pair) -> io::Result<()> {
    let (r, a) = pair.bytes();
    files.write(names.0, r)?;
    files.write(names.1, a)?;
    let record = pair.record();
    let recipient = files.read(names.0)?;
    let admin = files.read(names.1)?;
    assert_eq!(recipient, r);
    assert_eq!(admin, a);
    Administrator::restore_pair(
        ROUTE,
        Grant::Install,
        SCHEME,
        key(),
        (&recipient, &admin),
        &record,
    )
    .map_err(|_| io::Error::other("invalid staged pair"))?;
    files.write("pending", &record)?;
    assert_eq!(files.read("pending")?, record);
    Ok(())
}

// Start from the committed files each time we acquire the writer lock.
// No unpublished snapshot or record from an earlier attempt is trusted.
fn prepare_revocations(files: &Copies, expected: &[u8; 64]) -> io::Result<Pair> {
    let record = files.read("seal")?;
    assert_eq!(record, expected);
    let (mut slot, mut admin) = Administrator::restore_pair(
        ROUTE,
        Grant::Install,
        SCHEME,
        key(),
        (&files.read("a")?, &files.read("admin-a")?),
        &record,
    )
    .map_err(|_| io::Error::other("missing base pair"))?;
    assert_eq!(admin.change(1, Action::Revoke), Ok(()));
    assert_eq!(slot.revoke(ROUTE, 7), Ok(()));
    let next = admin
        .paired_checkpoint(&slot)
        .map_err(|_| io::Error::other("next"))?;
    stage(files, ("b", "admin-b"), &next)?;
    assert_eq!(files.read("seal")?, expected);
    Ok(next)
}

pub(super) fn recover(files: &Copies) -> io::Result<i32> {
    let record = files.read("seal")?;
    let [base, revoked] = images()?;
    for (name, authority) in [("a", "admin-a"), ("b", "admin-b")] {
        let r = files.read(name)?;
        let a = files.read(authority)?;
        let Ok((slot, mut admin)) =
            Administrator::restore_pair(ROUTE, Grant::Install, SCHEME, key(), (&r, &a), &record)
        else {
            continue;
        };
        // Both fixture states reject Resume, for different reasons.
        let result = admin.change(1, Action::Resume);
        if slot.checkpoint().as_bytes() == base.as_bytes() {
            assert_eq!(result, Err(Error::Authority(Authority::Transition)));
            return Ok(ACTIVE_PAIR);
        }
        assert_eq!(slot.checkpoint().as_bytes(), revoked.as_bytes());
        assert_eq!(result, Err(Error::Authority(Authority::Revoked)));
        return Ok(REVOKED_PAIR);
    }
    Ok(NO_PAIR)
}

#[test]
fn one_record_selects_both_files() -> io::Result<()> {
    let fixture = Fixture::new()?;
    let files = &fixture.0;
    let directory = files.path();
    let writer = || -> io::Result<File> {
        let guard = File::options()
            .read(true)
            .write(true)
            .open(directory.join("lock"))?;
        guard.try_lock()?;
        Ok(guard)
    };
    let publish = || super::fs::rename(directory.join("pending"), directory.join("seal"));
    let check = |code| -> io::Result<()> {
        let mut reader = fixture.start("recover-pair")?;
        assert_eq!(wait_for(|| reader.0.try_wait())?.code(), Some(code));
        Ok(())
    };

    let initial = {
        let _guard = writer()?;
        let admin = Administrator::new(ROUTE, Grant::Install, SCHEME, key())
            .map_err(|_| io::Error::other("admin"))?;
        let slot = files
            .restart(&read_seal(files)?)?
            .map_err(|_| io::Error::other("recipient"))?;
        let initial = admin
            .paired_checkpoint(&slot)
            .map_err(|_| io::Error::other("base"))?;
        stage(files, ("a", "admin-a"), &initial)?;
        publish()?;
        prepare_revocations(files, &initial.record())?;
        initial
    };
    check(ACTIVE_PAIR)?;
    let next = {
        let _guard = writer()?;
        // Simulate stale staging files. Resuming by renaming pending alone
        // would now either republish A or leave an unusable copy of B.
        files.write("pending", &initial.record())?;
        files.write("admin-b", &[])?;
        let next = prepare_revocations(files, &initial.record())?;
        publish()?;
        next
    };
    check(REVOKED_PAIR)?;
    {
        let _guard = writer()?;
        // The correct recipient remains in B, but its matching administrator
        // can now only be found in A. Never search the two halves separately.
        files.write("admin-a", next.bytes().1)?;
        files.write("admin-b", initial.bytes().1)?;
    }
    check(NO_PAIR)?;
    assert_eq!(files.read("seal")?, next.record());
    Ok(())
}
