//! H95. A trusted coordinator chooses the committed history and live verifier together.

extern crate std;

pub(super) mod durable;
pub(super) mod process;

use super::{
    decode_hex,
    rotated_ledger::{Failure as LedgerError, Fixture, PREFIX, TOTAL},
    transfer_history::{History, Outcome},
    transfer_signatures::CONTEXT,
};
use crate::verification::{
    Action, Error,
    registry::{Verifier, checkpoint, receipt},
};
use process::{Cut, Store};
use std::{
    fs::{self, File},
    io::{self, Read},
    path::{Path, PathBuf},
    vec::Vec,
};

const FRESH: i32 = 61;
const RETRY: i32 = 62;
const REVOKED: i32 = 63;
const MISSING: i32 = 64;
const LENGTH: i32 = 65;
const SEAL: i32 = 66;
const HISTORY: i32 = 67;
const CONFIRMED: i32 = 68;
const PAID: [u64; 3] = [0, 2300, 10];

fn unexpected(err: impl core::fmt::Debug) -> io::Error {
    io::Error::other(std::format!("unexpected H95 result: {err:?}"))
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Head {
    Two,
    Three,
    Revoked,
}

use Head::{Revoked, Three, Two};

impl Head {
    fn clock(self) -> u8 {
        match self {
            Two => 21,
            Three => 22,
            Revoked => 23,
        }
    }

    fn next(self) -> io::Result<Self> {
        match self {
            Two => Ok(Three),
            Three => Ok(Revoked),
            Revoked => Err(io::Error::other("no transition after revocation")),
        }
    }

    // H95.1. Independently encoded QGV1, OpenSSL SHA3-256.
    fn seal(self) -> io::Result<[u8; 32]> {
        decode_hex(match self {
            Two => "5edeb61ac91b1a925038e5994dc56a4bb0d3e677a582b07431a194cc21428b98",
            Three => "852abb521a4392746419d17d163f98bc5df3ac82d212fff2b817e85bbf8c2179",
            Revoked => "416ba943009c0ca553bf89f603e270bc3820fb1cb1c73073364ed45803c11195",
        })
        .map_err(unexpected)
    }

    fn paths(self, dir: &Path) -> [PathBuf; 2] {
        let n = self.clock();
        [
            dir.join(std::format!("history-{n}")),
            dir.join(std::format!("live-{n}")),
        ]
    }
}

#[derive(Debug)]
pub(super) enum Failure {
    Refused(i32),
    Io(io::Error),
}

impl From<io::Error> for Failure {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

pub(super) fn read(path: &Path, size: usize) -> Result<Vec<u8>, Failure> {
    let file = match File::open(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Err(Failure::Refused(MISSING)),
        other => other?,
    };
    // H108 raises the largest limit to 17,236 + 1, including one trailing-byte probe.
    let mut out = Vec::with_capacity(size + 1);
    file.take(u64::try_from(size + 1).map_err(unexpected)?)
        .read_to_end(&mut out)?;
    if out.len() != size {
        return Err(Failure::Refused(LENGTH));
    }
    Ok(out)
}

struct Pair<'a> {
    archive: Vec<u8>,
    history: History,
    current: Verifier<'a>,
}

impl<'a> Pair<'a> {
    fn open(dir: &Path, head: Head, fixture: &'a Fixture) -> Result<Self, Failure> {
        let [journal, live] = head.paths(dir);
        let archive = read(&journal, if head == Two { PREFIX } else { TOTAL })?;
        let snapshot = read(&live, 127)?;
        let revision = if head == Revoked { 9 } else { 8 };
        let config = fixture.registration(revision);
        let current = match Verifier::restore(config, &snapshot, &head.seal()?) {
            Ok(current) => current,
            Err(checkpoint::Error::Seal) => return Err(Failure::Refused(SEAL)),
            Err(e) => return Err(unexpected(e).into()),
        };
        let history = if head == Two {
            fixture.restore_prefix(&archive)
        } else {
            fixture.restore(&archive)
        }
        .map_err(|issue| match issue {
            LedgerError::Receipt(receipt::Error::Seal) => Failure::Refused(HISTORY),
            other => Failure::Io(unexpected(other)),
        })?;
        let (rev, generation, _, floor) = current.status();
        assert_eq!(
            (rev, generation, floor),
            (revision, 5, u64::from(head.clock()))
        );
        assert_eq!(
            history.state(),
            if head == Two { [500, 1800, 9] } else { PAID }
        );
        Ok(Self {
            archive,
            history,
            current,
        })
    }

    fn probe(&mut self, head: Head, fixture: &Fixture) -> io::Result<i32> {
        let (body, signature) = fixture.current(2).map_err(unexpected)?;
        let now = u64::from(head.clock());
        assert_eq!(
            self.current.verify(now - 1, CONTEXT, body, signature).err(),
            Some(Error::ClockRollback)
        );
        let checked = match self.current.verify(now, CONTEXT, body, signature) {
            Ok(checked) => checked,
            Err(Error::Revoked) => return Ok(REVOKED),
            Err(e) => return Err(unexpected(e)),
        };
        let request = checked.message().try_into().map_err(unexpected)?;
        match self.history.apply_verified(request) {
            Ok(Outcome::Applied(PAID)) => Ok(FRESH),
            Ok(Outcome::Duplicate(PAID)) => Ok(RETRY),
            other => Err(unexpected(other)),
        }
    }

    fn prepare(&mut self, head: Head, fixture: &Fixture) -> io::Result<checkpoint::Snapshot> {
        let next = head.next()?;
        if head == Two {
            let (body, signature) = fixture.current(2).map_err(unexpected)?;
            let recorded = self
                .current
                .verify_recorded(22, CONTEXT, body, signature)
                .map_err(unexpected)?;
            let request = recorded.message().try_into().map_err(unexpected)?;
            assert_eq!(
                self.history.apply_verified(request),
                Ok(Outcome::Applied(PAID))
            );
            self.archive
                .extend_from_slice(recorded.snapshot().as_bytes());
            self.archive.extend_from_slice(recorded.message());
            self.archive.extend_from_slice(signature);
        } else {
            self.current
                .change(23, 8, 9, 5, Action::Revoke)
                .map_err(unexpected)?;
        }
        assert_eq!(self.archive.len(), TOTAL);
        let snapshot = self.current.checkpoint();
        assert_eq!(snapshot.seal(), next.seal()?);
        Ok(snapshot)
    }

    fn stage(&mut self, dir: &Path, head: Head, fixture: &Fixture) -> io::Result<i32> {
        let snapshot = self.prepare(head, fixture)?;
        let [journal, live] = head.next()?.paths(dir);
        process::stage(&journal, &self.archive, "history")?;
        process::stage(&live, snapshot.as_bytes(), "pair")?;
        Ok(CONFIRMED)
    }
}

fn worker(dir: &Path, head: Head, write: bool) -> io::Result<i32> {
    let fixture = Fixture::load().map_err(unexpected)?;
    let mut pair = match Pair::open(dir, head, &fixture) {
        Ok(pair) => pair,
        Err(Failure::Refused(code)) => return Ok(code),
        Err(Failure::Io(e)) => return Err(e),
    };
    if write {
        pair.stage(dir, head, &fixture)
    } else {
        pair.probe(head, &fixture)
    }
}

fn faults(store: &Store) -> io::Result<()> {
    let [journal, live] = Revoked.paths(store.dir());
    let [old_journal, old_live] = Two.paths(store.dir());
    let [_, enabled] = Three.paths(store.dir());
    let history = read(&journal, TOTAL).map_err(unexpected)?;
    let snapshot = read(&live, 127).map_err(unexpected)?;

    // A rollback to 22 changes only the live authorization. The three
    // historical receipts remain identical and cannot tell us it happened.
    fs::copy(enabled, &live)?;
    store.probe(SEAL)?;
    fs::copy(old_journal, &journal)?;
    fs::copy(old_live, &live)?;
    store.probe(LENGTH)?;
    fs::write(&live, &snapshot)?;
    store.probe(LENGTH)?;
    fs::write(&journal, &history)?;
    store.probe(REVOKED)?;

    for (path, mut bytes, code) in [(journal, history, HISTORY), (live, snapshot, SEAL)] {
        fs::remove_file(&path)?;
        store.probe(MISSING)?;
        assert!(!path.try_exists()?);
        let (_, short) = bytes
            .split_last()
            .ok_or_else(|| io::Error::other("empty file"))?;
        fs::write(&path, short)?;
        store.probe(LENGTH)?;
        bytes.push(0);
        fs::write(&path, &bytes)?;
        store.probe(LENGTH)?;
        assert_eq!(bytes.pop(), Some(0));
        let tail = bytes
            .last_mut()
            .ok_or_else(|| io::Error::other("empty file"))?;
        *tail ^= 1;
        fs::write(&path, &bytes)?;
        store.probe(code)?;
        *bytes
            .last_mut()
            .ok_or_else(|| io::Error::other("empty file"))? ^= 1;
        fs::write(path, &bytes)?;
        store.probe(REVOKED)?;
    }
    Ok(())
}

fn check_retry_guard(store: &mut Store, head: Head, fixture: &Fixture) -> io::Result<()> {
    // The reader has exited. A file changed since its probe must stop cleanup.
    let [_, current] = head.paths(store.dir());
    let [history, live] = head.next()?.paths(store.dir());
    let original = read(&current, 127).map_err(unexpected)?;
    let candidate = read(&live, 127).map_err(unexpected)?;
    let archive = read(&history, TOTAL).map_err(unexpected)?;
    fs::write(&current, &candidate)?;
    assert!(matches!(store.retry(fixture), Err(Failure::Refused(SEAL))));
    assert_eq!(read(&live, 127).map_err(unexpected)?, candidate);
    assert_eq!(read(&history, TOTAL).map_err(unexpected)?, archive);
    fs::write(current, original)
}

fn initial_snapshot() -> io::Result<[u8; 127]> {
    decode_hex::<127>(concat!(
        "5147563106090000000000000008000000000000000500000000000000140000000000000028",
        "bf56604e0b7beb4a69660982f458dcc0820de8b0f66546296b258bbb7e3b435d",
        "6e6f64652d415147582f54582f763100000000000000001501",
        "962fd8e5ea779b909f19fa03a4bffbc6094f207597ecddc66d79becbe5caa777"
    ))
    .map_err(unexpected)
}

#[test]
fn pair_commit_and_restart() -> io::Result<()> {
    process::worker_entry()?;
    let fixture = Fixture::load().map_err(unexpected)?;
    let archive = fixture.archive().map_err(unexpected)?;
    let (prefix, _) = archive
        .split_at_checked(PREFIX)
        .ok_or_else(|| io::Error::other("short archive"))?;
    let snapshot = initial_snapshot()?;
    for (head, before, after) in [(Two, FRESH, RETRY), (Three, RETRY, REVOKED)] {
        for cut in [Cut::History, Cut::Pair, Cut::Mismatch, Cut::Committed] {
            let mut store = Store::new(prefix, &snapshot)?;
            if head == Three {
                store.advance(&fixture, Cut::None)?;
            }
            store.advance(&fixture, cut)?;
            if cut != Cut::Committed {
                store.probe(before)?;
                if cut == Cut::Pair {
                    check_retry_guard(&mut store, head, &fixture)?;
                }
                store.retry(&fixture).map_err(unexpected)?;
            }
            store.probe(after)?;
        }
    }

    let mut store = Store::new(prefix, &snapshot)?;
    // A failed spawn must release the launcher and leave the ledger usable.
    // Missing executables can instead yield a child that exits with 127.
    assert!(matches!(
        process::Worker::launch_with(|| Err(io::ErrorKind::NotFound.into())),
        Err(error) if error.kind() == io::ErrorKind::NotFound
    ));
    let mut invalid = std::process::Command::new(std::env::current_exe()?);
    assert!(matches!(
        process::Worker::launch(invalid.arg("--list").arg("invalid\0argument")),
        Err(error) if error.kind() == io::ErrorKind::InvalidInput
    ));
    store.probe(FRESH)?;
    store.advance(&fixture, Cut::None)?;
    let [journal, live] = Three.paths(store.dir());
    let [_, previous] = Two.paths(store.dir());
    assert_eq!(read(&journal, TOTAL).map_err(unexpected)?, archive);
    let current = read(&live, 127).map_err(unexpected)?;
    fs::copy(previous, &live)?;
    store.probe(SEAL)?;
    fs::write(live, current)?;
    store.probe(RETRY)?;
    store.advance(&fixture, Cut::None)?;
    faults(&store)
}
