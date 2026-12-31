//! D58. One process and a simulated independent trust record. Public data only.

extern crate std;

use super::recovery::{Copies, ROUTE, images};
use crate::poly::mlkem::recipient::{Record, Slot, snapshot::Snapshot};
use std::{
    boxed::Box,
    io,
    panic::{catch_unwind, resume_unwind},
    sync::{Barrier, Mutex, MutexGuard},
    thread,
};

type Seal = [u8; 32];

#[derive(Debug, PartialEq, Eq)]
enum Outcome {
    Conflict,
    Missing,
    Mismatch,
    Committed,
}

#[derive(Debug, PartialEq, Eq)]
enum Stage {
    Written,
    Checked,
    Published,
}

struct Host {
    writer: Mutex<()>,
    trusted: Mutex<Seal>,
    files: Copies,
}

fn lock<T>(mutex: &Mutex<T>) -> io::Result<MutexGuard<'_, T>> {
    mutex.lock().map_err(|_| io::Error::other("poisoned lock"))
}

impl Host {
    fn new(base: &Snapshot) -> io::Result<Self> {
        let files = Copies::new()?;
        files.write("a", base.as_bytes())?;
        Ok(Self {
            writer: Mutex::new(()),
            trusted: Mutex::new(base.seal()),
            files,
        })
    }

    fn commit(
        &self,
        expected: &Seal,
        next: &Snapshot,
        at: impl Fn(Stage, &str) -> io::Result<()>,
    ) -> io::Result<Outcome> {
        // Protect the files too. A late compare alone cannot undo a lost copy.
        let _writer = lock(&self.writer)?;
        if *lock(&self.trusted)? != *expected {
            return Ok(Outcome::Conflict);
        }
        let target = if Slot::restore(ROUTE, &self.files.read("a")?, expected).is_ok() {
            "b"
        } else if Slot::restore(ROUTE, &self.files.read("b")?, expected).is_ok() {
            "a"
        } else {
            return Ok(Outcome::Missing);
        };
        let seal = next.seal();
        self.files.write(target, next.as_bytes())?;
        at(Stage::Written, target)?;
        let bytes = self.files.read(target)?;
        if bytes != next.as_bytes() || Slot::restore(ROUTE, &bytes, &seal).is_err() {
            return Ok(Outcome::Mismatch);
        }
        at(Stage::Checked, target)?;
        {
            let mut current = lock(&self.trusted)?;
            if *current != *expected {
                return Ok(Outcome::Conflict);
            }
            *current = seal;
        }
        at(Stage::Published, target)?;
        Ok(Outcome::Committed)
    }

    fn check_restart(&self, expected: &Snapshot) -> io::Result<()> {
        let _writer = lock(&self.writer)?;
        let seal = *lock(&self.trusted)?;
        assert_eq!(seal, expected.seal());
        let slot = self
            .files
            .restart(&seal)?
            .map_err(|_| io::Error::other("lost commit"))?;
        assert_eq!(slot.checkpoint().as_bytes(), expected.as_bytes());
        Ok(())
    }
}

fn rotate(from: &Snapshot) -> io::Result<Snapshot> {
    let mut slot = Slot::restore(ROUTE, from.as_bytes(), &from.seal())
        .map_err(|_| io::Error::other("fixture"))?;
    let next = Record {
        revision: 8,
        hash: [0xdd; 32],
        valid: 100..300,
        fresh_until: 255,
    };
    assert_eq!(slot.update(121, ROUTE, 7, next), Ok(()));
    Ok(slot.checkpoint())
}

#[test]
fn competing_writers_preserve_winner() -> io::Result<()> {
    let [base, revoked] = images()?;
    let rotated = rotate(&base)?;
    let host = Host::new(&base)?;
    let expected = base.seal();
    let start = Barrier::new(2);
    let attempt = |next: &Snapshot| {
        start.wait();
        host.commit(&expected, next, |_, _| Ok(()))
    };
    let (left, right) = thread::scope(|scope| {
        let other = scope.spawn(|| attempt(&revoked));
        let right = attempt(&rotated);
        (other.join(), right)
    });
    let left = left.map_err(|_| io::Error::other("writer unwound"))??;
    let winner = match (left, right?) {
        (Outcome::Committed, Outcome::Conflict) => &revoked,
        (Outcome::Conflict, Outcome::Committed) => &rotated,
        _ => {
            return Err(io::Error::other(
                "expected exactly one commit and one conflict",
            ));
        }
    };
    assert_eq!(host.files.read("a")?, base.as_bytes());
    assert_eq!(host.files.read("b")?, winner.as_bytes());
    host.check_restart(winner)
}

#[test]
fn interrupted_commit_reopens_trusted_snapshot() -> io::Result<()> {
    let [base, revoked] = images()?;
    for stop in [Stage::Checked, Stage::Published] {
        let host = Host::new(&base)?;
        let cause = catch_unwind(|| {
            host.commit(&base.seal(), &revoked, |stage, _| {
                if stage == stop {
                    resume_unwind(Box::new(stage));
                }
                Ok(())
            })
        })
        .err();
        assert_eq!(
            cause.as_ref().and_then(|e| e.downcast_ref::<Stage>()),
            Some(&stop)
        );
        assert!(host.writer.is_poisoned());
        // Lose the writer lock. Keep only the files and independent record.
        let host = Host {
            writer: Mutex::new(()),
            ..host
        };
        assert_eq!(host.files.read("b")?, revoked.as_bytes());
        if stop == Stage::Checked {
            host.check_restart(&base)?;
        } else {
            host.check_restart(&revoked)?;
            let rotated = rotate(&revoked)?;
            assert_eq!(
                host.commit(&base.seal(), &rotated, |_, _| Ok(()))?,
                Outcome::Conflict
            );
            assert_eq!(host.files.read("a")?, base.as_bytes());
            assert_eq!(
                host.commit(&revoked.seal(), &rotated, |_, _| Ok(()))?,
                Outcome::Committed
            );
            assert_eq!(host.files.read("b")?, revoked.as_bytes());
            host.check_restart(&rotated)?;
        }
    }
    Ok(())
}

#[test]
fn readback_mismatch_rejects_commit() -> io::Result<()> {
    let [base, revoked] = images()?;
    let host = Host::new(&base)?;
    assert_eq!(base.as_bytes().len(), revoked.as_bytes().len());
    let result = host.commit(&base.seal(), &revoked, |stage, target| {
        assert_eq!(stage, Stage::Written);
        host.files.write(target, base.as_bytes())
    })?;
    assert_eq!(result, Outcome::Mismatch);
    host.check_restart(&base)?;

    // Neither file matches the old seal. Do not guess an inactive position.
    host.files.write("a", &[])?;
    host.files.write("b", revoked.as_bytes())?;
    assert_eq!(
        host.commit(&base.seal(), &rotate(&base)?, |_, _| Ok(()))?,
        Outcome::Missing
    );
    assert_eq!(*lock(&host.trusted)?, base.seal());
    assert!(host.files.read("a")?.is_empty());
    assert_eq!(host.files.read("b")?, revoked.as_bytes());
    Ok(())
}

#[path = "mlkem_process.rs"]
mod process;
