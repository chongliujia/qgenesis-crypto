//! H98. A stable lock protects a separate, persistent selector across processes.

mod harness;
mod writers;

use super::{
    CONFIRMED, CONTEXT, Error, FRESH, Failure, Fixture, HISTORY, Head, LENGTH, MISSING, Outcome,
    PAID, Pair, RETRY, REVOKED, Revoked, SEAL, Three, Two, decode_hex, read,
    std::{
        fs::{self, File, TryLockError},
        io::{self, Read, Write},
        path::Path,
    },
    unexpected,
};
use crate::sha3::sha3_256;
use harness::Site;

const HEAD_SIZE: usize = 38;
const BAD_HEAD: i32 = 71;
const STALE: i32 = 72;
const INVALID_SIGNATURE: i32 = 73;
const SELECTED: &str = "trusted/head";
const PENDING: &str = "trusted/pending";
const LOCK: &str = "trusted/lock";

#[derive(Clone, Copy)]
#[repr(u8)]
enum Op {
    Probe,
    Pay,
    Revoke,
    InvalidPay,
}

#[derive(Clone, Copy, Eq, PartialEq)]
#[repr(u8)]
enum Stage {
    Run,
    Contended,
    History,
    BeforeCommit,
    Committed,
}

fn record(head: Head) -> [u8; HEAD_SIZE] {
    let mut bytes = [0; HEAD_SIZE];
    bytes[..4].copy_from_slice(b"QGH1");
    bytes[4] = head.clock();
    bytes[5] = !bytes[4];
    let checksum = sha3_256(&bytes[..6]);
    bytes[6..].copy_from_slice(&checksum);
    bytes
}

fn decode(bytes: &[u8]) -> Result<Head, Failure> {
    let bytes: &[u8; HEAD_SIZE] = bytes.try_into().map_err(|_| Failure::Refused(LENGTH))?;
    if &bytes[..4] != b"QGH1" || bytes[4] != !bytes[5] || bytes[6..] != sha3_256(&bytes[..6]) {
        return Err(Failure::Refused(BAD_HEAD));
    }
    match bytes[4] {
        21 => Ok(Two),
        22 => Ok(Three),
        23 => Ok(Revoked),
        _ => Err(Failure::Refused(BAD_HEAD)),
    }
}

fn current(dir: &Path) -> Result<Head, Failure> {
    decode(&read(&dir.join(SELECTED), HEAD_SIZE)?)
}

pub(in crate::tests) fn write_new(path: &Path, bytes: &[u8]) -> Result<(), Failure> {
    {
        let mut file = File::create_new(path)?;
        file.write_all(bytes)?;
        file.sync_all()?;
    }
    if read(path, bytes.len())? != bytes {
        return Err(io::Error::other("readback mismatch").into());
    }
    Ok(())
}

pub(in crate::tests) fn sync_dir(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    File::open(dir)?.sync_all()?;
    #[cfg(not(unix))]
    let _ = dir;
    Ok(())
}

fn commit(
    dir: &Path,
    head: Head,
    pair: &mut Pair<'_>,
    fixture: &Fixture,
    pause: Stage,
) -> Result<i32, Failure> {
    let next = head.next()?;
    let snapshot = pair.prepare(head, fixture)?;
    let [journal, live] = next.paths(dir);
    let pending = dir.join(PENDING);
    // Only after reloading the selected pair under the lock may we replace
    // leftover candidates. No reader considers them committed.
    for path in [&journal, &live, &pending] {
        match fs::remove_file(path) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
    }
    write_new(&journal, &pair.archive)?;
    pause.at(Stage::History)?;
    write_new(&live, snapshot.as_bytes())?;
    sync_dir(dir)?;
    write_new(&pending, &record(next))?;
    pause.at(Stage::BeforeCommit)?;

    if current(dir)? != head || decode(&read(&pending, HEAD_SIZE)?)? != next {
        return Err(Failure::Refused(BAD_HEAD));
    }
    Pair::open(dir, next, fixture)?;
    fs::rename(pending, dir.join(SELECTED))?;
    sync_dir(&dir.join("trusted"))?;
    pause.at(Stage::Committed)?;
    if current(dir)? != next {
        return Err(Failure::Refused(BAD_HEAD));
    }
    Pair::open(dir, next, fixture)?;
    Ok(CONFIRMED)
}

fn retry(pair: &mut Pair<'_>, head: Head, fixture: &Fixture, op: Op) -> io::Result<i32> {
    let (body, signature) = fixture.current(2).map_err(unexpected)?;
    let mut supplied = *signature;
    if matches!(op, Op::InvalidPay) {
        supplied[0] ^= 1;
    }
    // A caller with a matching sequence still has to verify the delivered signature.
    let checked = match pair
        .current
        .verify(u64::from(head.clock()), CONTEXT, body, &supplied)
    {
        Err(Error::InvalidSignature) => return Ok(INVALID_SIGNATURE),
        Err(Error::Revoked) => return Ok(REVOKED),
        Err(e) => return Err(unexpected(e)),
        Ok(checked) => checked,
    };
    let verified = checked.message().try_into().map_err(unexpected)?;
    match pair.history.apply_verified(verified) {
        Ok(Outcome::Duplicate(PAID)) => Ok(RETRY),
        other => Err(unexpected(other)),
    }
}

fn coordinate(dir: &Path, op: Op, pause: Stage) -> Result<i32, Failure> {
    let mut lock = File::options()
        .read(true)
        .write(true)
        .open(dir.join(LOCK))?;
    let mut marker = [0; 3];
    lock.read_exact(&mut marker)?;
    if &marker != b"H98" {
        return Err(io::Error::other("unexpected lock marker").into());
    }
    if pause == Stage::Contended {
        if !matches!(lock.try_lock(), Err(TryLockError::WouldBlock)) {
            return Err(io::Error::other("no other lock holder").into());
        }
        pause.at(Stage::Contended)?;
    }
    lock.lock()?;
    let head = current(dir)?;
    let fixture = Fixture::load().map_err(unexpected)?;
    let mut pair = Pair::open(dir, head, &fixture)?;
    let code = match (op, head) {
        (Op::Pay, Two) | (Op::Revoke, Three) => commit(dir, head, &mut pair, &fixture, pause)?,
        (Op::Probe, _) => pair.probe(head, &fixture)?,
        (Op::Revoke, Two) => STALE,
        (Op::Revoke, Revoked) => REVOKED,
        (Op::Pay | Op::InvalidPay, _) => retry(&mut pair, head, &fixture, op)?,
    };
    lock.unlock()?;
    Ok(code)
}

// H98.1. Independently constructed bytes with OpenSSL SHA3-256.
fn expected(head: Head) -> io::Result<[u8; HEAD_SIZE]> {
    decode_hex(match head {
        Two => "5147483115eaf9f7be7ba166b7e2d8c626b8a0aaf2ed00046435a5c12d06a2f21c5dc77aeb05",
        Three => "5147483116e921551a6954727f8366637f4020a7ddf486548f52e5bf1809b1642ed88ff9cb9e",
        Revoked => "5147483117e8fdb73a189df95fc76c0c9692b01a895da6576618d5b23c07833b1a92f1fe711d",
    })
    .map_err(unexpected)
}

fn check_record(dir: &Path, head: Head) -> io::Result<()> {
    assert_eq!(
        read(&dir.join(SELECTED), HEAD_SIZE).map_err(unexpected)?,
        expected(head)?
    );
    Ok(())
}

#[test]
fn coordinator_exit_and_retry() -> io::Result<()> {
    harness::worker_entry()?;
    for (op, head, before, after) in [
        (Op::Pay, Two, FRESH, RETRY),
        (Op::Revoke, Three, RETRY, REVOKED),
    ] {
        for cut in [Stage::History, Stage::BeforeCommit, Stage::Committed] {
            let site = Site::new()?;
            if head == Three {
                site.run(Op::Pay, CONFIRMED)?;
            }
            let next = head.next()?;
            let worker = site.park(op, cut)?;
            let [history, live] = next.paths(site.dir());
            assert!(history.try_exists()?);
            assert_eq!(live.try_exists()?, cut != Stage::History);
            assert_eq!(
                site.dir().join(PENDING).try_exists()?,
                cut == Stage::BeforeCommit
            );
            worker.kill()?;

            let committed = cut == Stage::Committed;
            check_record(site.dir(), if committed { next } else { head })?;
            site.run(Op::Probe, if committed { after } else { before })?;
            site.run(op, if committed { after } else { CONFIRMED })?;
            check_record(site.dir(), next)?;
            site.run(Op::Probe, after)?;
        }
    }
    Ok(())
}

fn malformed() -> io::Result<()> {
    for head in [Two, Three, Revoked] {
        let bytes = expected(head)?;
        assert_eq!(record(head), bytes);
        for n in 0..HEAD_SIZE {
            assert!(matches!(
                decode(bytes.split_at(n).0),
                Err(Failure::Refused(LENGTH))
            ));
        }
        for n in 0..HEAD_SIZE {
            for shift in 0..8 {
                let mut changed = bytes;
                *changed
                    .get_mut(n)
                    .ok_or_else(|| io::Error::other("selector index"))? ^= 1 << shift;
                assert!(matches!(decode(&changed), Err(Failure::Refused(BAD_HEAD))));
            }
        }
    }
    for invalid in [
        "5147483114ebee7dfec7bd1eea2f456f0cb02cda6f71faf4c2cbee5ca19988cdc71d17e41e3f",
        "5147483115e9194e80a170363ba1f7ee31e080bb213696e1c338b05b51406bdcbfac00d22558",
        "5147483215eaca80c45d818a1247b2188f4e5b0614a5d99a4febdf0c58898b6669fe27ba2c6c",
    ] {
        let bytes = decode_hex::<HEAD_SIZE>(invalid).map_err(unexpected)?;
        assert_eq!(sha3_256(&bytes[..6]), bytes[6..]);
        assert!(matches!(decode(&bytes), Err(Failure::Refused(BAD_HEAD))));
    }
    Ok(())
}

#[test]
fn invalid_selection_never_falls_back() -> io::Result<()> {
    malformed()?;
    let site = Site::new()?;
    let dir = site.dir();
    let chosen = dir.join(SELECTED);
    let pending = dir.join(PENDING);
    let worker = site.park(Op::Pay, Stage::BeforeCommit)?;
    fs::write(&pending, expected(Revoked)?)?;
    worker.resume(BAD_HEAD)?;
    check_record(dir, Two)?;
    let worker = site.park(Op::Pay, Stage::BeforeCommit)?;
    fs::copy(Two.paths(dir)[1].as_path(), &Three.paths(dir)[1])?;
    worker.resume(SEAL)?;
    check_record(dir, Two)?;

    site.run(Op::Pay, CONFIRMED)?;
    site.run(Op::Revoke, CONFIRMED)?;
    check_record(dir, Revoked)?;
    fs::write(&pending, expected(Three)?)?;
    fs::remove_file(&chosen)?;
    site.run(Op::Pay, MISSING)?;
    assert!(!chosen.try_exists()?);
    let original = expected(Revoked)?;
    fs::write(&chosen, &original[..37])?;
    site.run(Op::Pay, LENGTH)?;
    let mut bytes = original.to_vec();
    bytes.push(0);
    fs::write(&chosen, &bytes)?;
    site.run(Op::Pay, LENGTH)?;
    let mut bad = expected(Revoked)?;
    bad[6] ^= 1;
    fs::write(&chosen, bad)?;
    site.run(Op::Pay, BAD_HEAD)?;
    assert_eq!(read(&chosen, HEAD_SIZE).map_err(unexpected)?, bad);
    fs::write(&chosen, expected(Revoked)?)?;
    let [history, live] = Revoked.paths(dir);
    let snapshot = read(&live, 127).map_err(unexpected)?;
    fs::copy(&Three.paths(dir)[1], &live)?;
    site.run(Op::Pay, SEAL)?;
    fs::write(&live, snapshot)?;
    let mut archive = read(&history, super::TOTAL).map_err(unexpected)?;
    *archive
        .first_mut()
        .ok_or_else(|| io::Error::other("history"))? ^= 1;
    fs::write(&history, archive)?;
    site.run(Op::Pay, HISTORY)?;
    check_record(dir, Revoked)?;
    Ok(())
}
