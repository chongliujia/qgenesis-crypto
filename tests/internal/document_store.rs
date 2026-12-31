//! F83. Single-object delivery and recovery in a trusted test directory.

extern crate std;

#[path = "document_process.rs"]
mod control;

use super::file_receiver::{Budget, Fixture, ID, Problem, SIZE, check, stage};
use crate::verification::{Action, Error, KeySlot};
use control::{Store, checkpoint};
use std::{
    fs::{self, File},
    io::{self, Read},
    path::Path,
};

const NEW: i32 = 91;
const EXISTING: i32 = 92;
const SHORT: i32 = 93;
const DAMAGED: i32 = 94;
const CHANGED: i32 = 95;
const WITHDRAWN: i32 = 96;
const EXPIRED: i32 = 97;

// Only the parent can change this independent authority. Keep the returned
// handle alive until the operation that requires stable policy has finished.
fn authority(slot: &mut KeySlot<'_>) -> io::Result<(File, u64)> {
    let mut guard = File::options().read(true).write(true).open("authority")?;
    guard.lock()?;
    let mut raw = [0; 2];
    guard.read_exact(&mut raw)?;
    let [state, now] = raw;
    if guard.read(&mut [0])? != 0 || !matches!(state, b'E' | b'R') {
        return Err(io::Error::other("bad authority record"));
    }
    if state == b'R' {
        slot.change(4, Action::Revoke)
            .map_err(|_| io::Error::other("wrong generation"))?;
    }
    Ok((guard, u64::from(now)))
}

fn rejected(problem: Problem) -> io::Result<i32> {
    match problem {
        Problem::Io(e) if e.kind() == io::ErrorKind::UnexpectedEof => Ok(SHORT),
        Problem::Consumer(Error::InvalidSignature) => Ok(DAMAGED),
        Problem::Consumer(Error::SnapshotMismatch) => Ok(CHANGED),
        Problem::Consumer(Error::Revoked) => Ok(WITHDRAWN),
        Problem::Consumer(Error::Expired) => Ok(EXPIRED),
        other => Err(io::Error::other(std::format!(
            "file processing failed: {other}"
        ))),
    }
}

fn deliver(role: &str) -> io::Result<i32> {
    let _writer = control::exclusive(role)?;
    let current = Path::new("current");
    let candidate = Path::new("pending");
    // A crash just after publication leaves two names for the SAME object.
    // Only unlink a stale name. Never truncate or adopt a previous candidate.
    if candidate.try_exists()? {
        fs::remove_file(candidate)?;
    }
    let fixture = Fixture::load().map_err(io::Error::other)?;
    let mut slot = fixture.slot().map_err(io::Error::other)?;
    let (guard, start) = authority(&mut slot)?;
    drop(guard);
    let mut budget = Budget::new(4096);
    let existing = current.try_exists()?;
    let verified = if existing {
        // Recovery needs the committed bytes and the pinned detached signature.
        stage(
            &mut slot,
            start,
            &fixture.signature,
            &mut File::open(current)?,
            &mut io::sink(),
            &mut budget,
        )
    } else {
        let mut input = File::open("input")?;
        let mut dest = File::create_new(candidate)?;
        let result = stage(
            &mut slot,
            start,
            &fixture.signature,
            &mut input,
            &mut dest,
            &mut budget,
        );
        if result.is_ok() {
            dest.sync_all()?;
        }
        result
    };
    let readback = match verified {
        Ok(p) => p,
        Err(e) => return rejected(e),
    };
    checkpoint(role, "written")?;
    let object = if existing { current } else { candidate };
    let confirmed = match check(readback, &mut File::open(object)?, &mut budget) {
        Ok(c) => c,
        Err(e) => return rejected(e),
    };
    checkpoint(role, "before")?;
    let (guard, now) = authority(&mut slot)?;
    let receipt = match confirmed.accept(&mut slot, now) {
        Ok(r) => r,
        Err(e) => return rejected(Problem::Consumer(e)),
    };
    assert_eq!(receipt.length(), SIZE);
    assert_eq!(*receipt.digest(), ID);
    assert_eq!(receipt.generation(), 4);
    if !existing {
        fs::hard_link(candidate, current)?;
    }
    drop(guard);
    if existing {
        return Ok(EXISTING);
    }
    checkpoint(role, "after")?;
    fs::remove_file(candidate)?;
    Ok(NEW)
}

#[test]
fn restart_and_contending_writers() -> io::Result<()> {
    control::worker_entry()?;
    // The first writer was ready to publish. A stale candidate cannot make
    // the next request succeed when the input has since been truncated.
    let files = Store::new()?;
    let mut first = files.start("before")?;
    first.reached(&files, "before")?;
    files.contents("pending", 0xff)?;
    files.absent("current")?;
    files.shorten("input")?;
    let mut second = files.start("contender")?;
    second.reached(&files, "blocked")?;
    first.interrupt()?;
    second.finish(SHORT)?;
    files.absent("current")?;
    files.input()?;
    files.start("retry")?.finish(NEW)?;
    files.contents("current", 0xff)?;
    files.absent("pending")?;

    // The first writer committed but never replied. Recovery must work
    // without the sender, even with both directory entries still present.
    let committed = Store::new()?;
    let mut owner = committed.start("after")?;
    owner.reached(&committed, "after")?;
    committed.contents("current", 0xff)?;
    committed.contents("pending", 0xff)?;
    committed.remove_input()?;
    let mut contender = committed.start("contender")?;
    contender.reached(&committed, "blocked")?;
    owner.interrupt()?;
    contender.finish(EXISTING)?;
    committed.absent("pending")?;
    committed.contents("current", 0xff)?;
    committed.policy([b'E', 30])?;
    committed.start("retry")?.finish(EXPIRED)?;
    committed.contents("current", 0xff)?;
    Ok(())
}

#[test]
fn damaged_or_withdrawn_files() -> io::Result<()> {
    let files = Store::new()?;
    let mut reader = files.start("written")?;
    reader.reached(&files, "written")?;
    files.corrupt("pending")?;
    reader.resume()?;
    reader.finish(CHANGED)?;
    files.absent("current")?;

    let mut auth = files.start("before")?;
    auth.reached(&files, "before")?;
    files.policy([b'R', 22])?;
    auth.resume()?;
    auth.finish(WITHDRAWN)?;
    files.absent("current")?;
    files.start("retry")?.finish(WITHDRAWN)?;
    files.absent("current")?;

    let damaged = Store::new()?;
    damaged.start("retry")?.finish(NEW)?;
    damaged.corrupt("current")?;
    damaged.start("retry")?.finish(DAMAGED)?;
    damaged.contents("current", 0xfe)?;
    damaged.shorten("current")?;
    damaged.start("retry")?.finish(SHORT)?;
    damaged.still_short()?;
    damaged.absent("pending")?;
    Ok(())
}
