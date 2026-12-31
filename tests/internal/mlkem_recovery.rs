//! D57.1. Reopen two disposable files at each simulated interruption. The
//! trusted commit record lives outside both files. No power-loss guarantee.

extern crate std;

use super::RecoveryError;
use crate::poly::mlkem::recipient::{
    Error, KeyInput, MlKem, Record, Route, Slot, preflight, snapshot::Snapshot,
};
use std::{
    env, format, fs,
    io::{self, Read, Write},
    path::{Path, PathBuf},
    process,
    vec::Vec,
};

pub(super) const ROUTE: Route<'static> = Route {
    id: b"Bob",
    purpose: b"file",
    set: MlKem::Kem768,
};
const MAX: usize = 851; // R55.1, both labels 255 bytes and all 8 retired hashes.

pub(super) struct Copies {
    dir: PathBuf,
    owner: bool,
}

impl Copies {
    pub(super) fn new() -> io::Result<Self> {
        let parent = env::temp_dir().canonicalize()?;
        let mut builder = fs::DirBuilder::new();
        builder.recursive(false);
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
        for i in 0..128 {
            let dir = parent.join(format!("qg-recovery-{}-{i}", process::id()));
            match builder.create(&dir) {
                Ok(()) => return Ok(Self { dir, owner: true }),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e),
            }
        }
        Err(io::Error::other("no exclusive temporary directory"))
    }

    pub(super) fn path(&self) -> &Path {
        &self.dir
    }

    // Only the process which created the test directory may remove it.
    pub(super) fn child() -> io::Result<Self> {
        let dir = env::current_dir()?.canonicalize()?;
        let parent = env::temp_dir().canonicalize()?;
        let label = dir.file_name().and_then(|name| name.to_str());
        let valid = label
            .and_then(|name| name.strip_prefix("qg-recovery-"))
            .and_then(|suffix| suffix.split_once('-'))
            .is_some_and(|(pid, index)| {
                pid.parse::<u32>().is_ok() && index.parse::<u8>().is_ok_and(|n| n < 128)
            });
        if dir.parent() != Some(&parent) || !valid {
            return Err(io::Error::other("expected an isolated recovery directory"));
        }
        Ok(Self { dir, owner: false })
    }

    pub(super) fn write(&self, name: &str, bytes: &[u8]) -> io::Result<()> {
        let mut file = fs::File::create(self.dir.join(name))?;
        file.write_all(bytes)?;
        file.sync_all()
    }

    pub(super) fn read(&self, name: &str) -> io::Result<Vec<u8>> {
        let mut bytes = Vec::new();
        let file = match fs::File::open(self.dir.join(name)) {
            Ok(file) => file,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(bytes),
            Err(e) => return Err(e),
        };
        let limit = u64::try_from(MAX + 1).map_err(io::Error::other)?;
        file.take(limit).read_to_end(&mut bytes)?;
        Ok(bytes)
    }

    pub(super) fn restart(
        &self,
        seal: &[u8; 32],
    ) -> io::Result<Result<Slot<'static>, RecoveryError>> {
        let a = self.read("a")?;
        let b = self.read("b")?;
        Ok(Slot::recover(ROUTE, [&a, &b], seal))
    }
}

impl Drop for Copies {
    fn drop(&mut self) {
        if !self.owner {
            return;
        }
        for name in ["a", "b"] {
            let _ = fs::remove_file(self.dir.join(name));
        }
        let _ = fs::remove_dir(&self.dir);
    }
}

fn record(revision: u64, label: u8) -> Record {
    Record {
        revision,
        hash: [label; 32],
        valid: 100..300,
        fresh_until: 255,
    }
}

fn probe(slot: &mut Slot<'_>, now: u64) -> Option<Error> {
    slot.preflight(now, ROUTE, KeyInput::Raw(&[]), 1088, 32)
        .err()
}

pub(super) fn images() -> io::Result<[Snapshot; 2]> {
    // R55.3. The failed input check advances the clock to 121.
    let mut slot = Slot::new(ROUTE, record(5, 0xbb)).map_err(|_| io::Error::other("fixture"))?;
    assert_eq!(slot.update(110, ROUTE, 5, record(6, 0xaa)), Ok(()));
    assert_eq!(slot.update(120, ROUTE, 6, record(7, 0xcc)), Ok(()));
    assert_eq!(
        probe(&mut slot, 121),
        Some(Error::Input(preflight::Error::PublicKey))
    );
    let active = slot.checkpoint();
    assert_eq!(slot.revoke(ROUTE, 7), Ok(()));
    Ok([active, slot.checkpoint()])
}

#[test]
fn interrupted_revocation_uses_committed_seal() -> io::Result<()> {
    let copies = Copies::new()?;
    let [active, revoked] = images()?;
    let mut committed = active.seal();
    copies.write("a", active.as_bytes())?;
    assert!(copies.restart(&committed)?.is_ok());
    let bytes = revoked.as_bytes();
    assert_eq!(bytes.len(), 156);
    assert_ne!(committed, revoked.seal());
    // The current seal must still select a, even after b is complete.
    for cut in [0, 19, 20, 78, 155, 156] {
        copies.write(
            "b",
            bytes.get(..cut).ok_or_else(|| io::Error::other("cut"))?,
        )?;
        let before = copies
            .restart(&committed)?
            .map_err(|_| io::Error::other("lost a"))?;
        assert_eq!(before.checkpoint().as_bytes(), active.as_bytes());
    }
    assert_eq!(copies.read("b")?, bytes);
    committed = revoked.seal();
    let mut after = copies
        .restart(&committed)?
        .map_err(|_| io::Error::other("lost b"))?;
    assert_eq!(after.checkpoint().as_bytes(), bytes);
    assert_eq!(probe(&mut after, 120), Some(Error::ClockRollback));
    assert_eq!(probe(&mut after, 121), Some(Error::Revoked));
    for retired in [0xbb, 0xaa] {
        assert_eq!(
            after.update(121, ROUTE, 7, record(8, retired)),
            Err(Error::Retired)
        );
    }
    assert_eq!(after.checkpoint().seal(), committed);
    Ok(())
}

#[test]
fn damaged_commit_never_falls_back() -> io::Result<()> {
    let copies = Copies::new()?;
    let [active, revoked] = images()?;
    let committed = revoked.seal();
    let bytes = revoked.as_bytes();
    copies.write("a", bytes)?;
    copies.write("b", active.as_bytes())?;
    assert!(copies.restart(&committed)?.is_ok());
    let mut damaged = bytes.to_vec();
    *damaged
        .last_mut()
        .ok_or_else(|| io::Error::other("empty snapshot"))? ^= 1;
    let mut oversized = bytes.to_vec();
    oversized.resize(MAX + 32, 0);
    let half = bytes.split_at(bytes.len() / 2).0;
    for bad in [active.as_bytes(), half, &damaged, &oversized] {
        copies.write("a", bad)?;
        assert_eq!(copies.restart(&committed)?.err(), Some(RecoveryError));
    }
    assert_eq!(copies.read("a")?.len(), MAX + 1);
    fs::remove_file(copies.path().join("a"))?;
    assert_eq!(copies.restart(&committed)?.err(), Some(RecoveryError));
    assert_eq!(copies.read("b")?, active.as_bytes());
    Ok(())
}
