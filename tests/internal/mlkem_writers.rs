//! D62. Hold a real file lock across publication and reject the other
//! process's proposal once it acquires the same lock with a stale seal.

use super::io::{Read, Write};
use super::{
    ACTIVE_SEAL, Copies, File, Fixture, Outcome, REVOKED, REVOKED_SEAL, ROTATED, TryLockError,
    Worker, commit_locked, decode_hex, images, io, process, read_seal, rotate, wait_for,
};

const COMMITTED: i32 = 74;
const CONFLICT: i32 = 75;
// OpenSSL SHA3-256 over the hand-assembled 188-byte D62.2 fixture.
const ROTATED_SEAL: &str = "b9356a470d60bce07a9a800b7db2702098adecde9ce8e10cabea5612ede8bea0";

fn checkpoint(marker: &str) -> io::Result<()> {
    File::create_new(marker)?;
    let mut signal = [0];
    io::stdin().read_exact(&mut signal)?;
    assert_eq!(&signal, b"+");
    Ok(())
}

pub(super) fn compete(role: &str, files: Copies, guard: &File) -> io::Result<()> {
    let expected = read_seal(&files)?;
    let [base, revoked] = images()?;
    assert_eq!(expected, base.seal());
    let next = match role {
        "revoke" => revoked,
        "rotate" => rotate(&base)?,
        _ => return Err(io::Error::other("unknown writer")),
    };
    match guard.try_lock() {
        Ok(()) => {}
        Err(TryLockError::WouldBlock) => {
            checkpoint("busy")?;
            guard.try_lock()?;
        }
        Err(TryLockError::Error(e)) => return Err(e),
    }
    let outcome = commit_locked(files, &expected, &next, |stage| {
        if stage == "before" {
            checkpoint("ready")?;
        }
        Ok(())
    })?;
    match outcome {
        Outcome::Committed => process::exit(COMMITTED),
        Outcome::Conflict => process::exit(CONFLICT),
        _ => Err(io::Error::other("unexpected commit outcome")),
    }
}

fn release(mut worker: Worker, code: i32) -> io::Result<()> {
    worker
        .0
        .stdin
        .take()
        .ok_or_else(|| io::Error::other("missing writer pipe"))?
        .write_all(b"+")?;
    assert_eq!(wait_for(|| worker.0.try_wait())?.code(), Some(code));
    Ok(())
}

#[test]
fn competing_processes_preserve_winner() -> io::Result<()> {
    let [base, revoked] = images()?;
    let rotated = rotate(&base)?;
    let original = decode_hex::<32>(ACTIVE_SEAL).map_err(io::Error::other)?;
    for (first, second, winner, digest, code) in [
        ("revoke", "rotate", &revoked, REVOKED_SEAL, REVOKED),
        ("rotate", "revoke", &rotated, ROTATED_SEAL, ROTATED),
    ] {
        let fixture = Fixture::new()?;
        let files = &fixture.0;
        let seal = decode_hex::<32>(digest).map_err(io::Error::other)?;
        let mut owner = fixture.start(first)?;
        owner.wait_at(files, "ready")?;
        let mut contender = fixture.start(second)?;
        contender.wait_at(files, "busy")?;
        assert_eq!(read_seal(files)?, original);
        assert_eq!(files.read("pending")?, seal);
        assert_eq!(files.read("a")?, base.as_bytes());
        assert_eq!(files.read("b")?, winner.as_bytes());

        let check_commit = || -> io::Result<()> {
            assert_eq!(read_seal(files)?, seal);
            assert!(!files.path().join("pending").try_exists()?);
            assert_eq!(files.read("a")?, base.as_bytes());
            assert_eq!(files.read("b")?, winner.as_bytes());
            Ok(())
        };
        release(owner, COMMITTED)?;
        check_commit()?;
        release(contender, CONFLICT)?;
        check_commit()?;
        let mut reader = fixture.start("recover")?;
        assert_eq!(wait_for(|| reader.0.try_wait())?.code(), Some(code));
    }
    Ok(())
}
