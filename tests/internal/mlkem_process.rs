//! D61. Interrupt a live writer, then recover in a fresh process.
//! The separate seal file models a commit point, not rollback protection.

use super::std::{
    env,
    fs::{self, File, TryLockError},
    io::{self, Read},
    process::{self, Child, Command, Stdio},
    sync::Mutex,
    thread,
    time::{Duration, Instant},
};
use super::{Copies, Host, Outcome, Seal, Snapshot, Stage, images, lock, rotate};
use crate::tests::decode_hex;

const TEST: &str = "poly::mlkem::recipient::sync::commit::process::restart_after_killed_writer";
const ROLE: &str = "QGENESIS_RECOVERY_WORKER";
const WAIT: Duration = Duration::from_secs(30);
// An incorrect --exact filter can run zero tests and exit 0.
const ACTIVE: i32 = 71;
const REVOKED: i32 = 72;
const ROTATED: i32 = 73;
// OpenSSL SHA3-256 over the R55.3 fixture with byte 19 set to 0 and 1.
const ACTIVE_SEAL: &str = "40a71a62c7f03f6c8021451c721855de4df82d6fe324f067c9a1a72f04a785ac";
const REVOKED_SEAL: &str = "5998ad25431dd6f65fe21702fefec7a46e333dd885481b8ad8f3ba88342e1ece";

struct Fixture(Copies);

impl Fixture {
    fn new() -> io::Result<Self> {
        let [base, _] = images()?;
        let fixture = Self(Copies::new()?);
        fixture.0.write("a", base.as_bytes())?;
        fixture.0.write("seal", &base.seal())?;
        fixture.0.write("lock", &[])?;
        Ok(fixture)
    }

    fn start(&self, role: &str) -> io::Result<Worker> {
        Command::new(env::current_exe()?)
            .args(["--exact", TEST, "--test-threads=1"])
            .env(ROLE, role)
            .current_dir(self.0.path())
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()
            .map(Worker)
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        for name in [
            "seal", "pending", "lock", "before", "after", "ready", "busy", "admin-a", "admin-b",
        ] {
            let _ = fs::remove_file(self.0.path().join(name));
        }
    }
}

struct Worker(Child);

impl Worker {
    fn wait_at(&mut self, files: &Copies, stage: &str) -> io::Result<()> {
        wait_for(|| {
            if self.0.try_wait()?.is_some() {
                return Err(io::Error::other("writer stopped before checkpoint"));
            }
            Ok(files.path().join(stage).try_exists()?.then_some(()))
        })
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        // Reap even on a timeout or failed assertion.
        if !matches!(self.0.try_wait(), Ok(Some(_))) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

fn wait_for<T>(mut poll: impl FnMut() -> io::Result<Option<T>>) -> io::Result<T> {
    let start = Instant::now();
    while start.elapsed() < WAIT {
        if let Some(value) = poll()? {
            return Ok(value);
        }
        thread::sleep(Duration::from_millis(10));
    }
    Err(io::Error::new(
        io::ErrorKind::TimedOut,
        "recovery worker timeout",
    ))
}

fn read_seal(files: &Copies) -> io::Result<Seal> {
    files
        .read("seal")?
        .try_into()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "expected one complete seal"))
}

fn recover(files: &Copies) -> io::Result<i32> {
    let slot = files
        .restart(&read_seal(files)?)?
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "no matching snapshot"))?;
    let recovered = slot.checkpoint();
    let [base, revoked] = images()?;
    if recovered.as_bytes() == base.as_bytes() {
        Ok(ACTIVE)
    } else if recovered.as_bytes() == revoked.as_bytes() {
        Ok(REVOKED)
    } else if recovered.as_bytes() == rotate(&base)?.as_bytes() {
        Ok(ROTATED)
    } else {
        Err(io::Error::other("unexpected recovered state"))
    }
}

fn pause_at(stage: &str) -> io::Result<()> {
    File::create_new(stage)?;
    // The parent never writes to this pipe. EOF also stops an orphaned child.
    let _ = io::stdin().read(&mut [0])?;
    Err(io::Error::other("writer resumed unexpectedly"))
}

// Called with the separate file lock held. Re-read the actual record here,
// independently of the caller's earlier observation.
fn commit_locked(
    files: Copies,
    expected: &Seal,
    next: &Snapshot,
    checkpoint: impl Fn(&str) -> io::Result<()>,
) -> io::Result<Outcome> {
    let host = Host {
        writer: Mutex::new(()),
        trusted: Mutex::new(read_seal(&files)?),
        files,
    };
    // The D58 in-memory result is provisional until the file is replaced.
    host.commit(expected, next, |stage, target| {
        if stage != Stage::Published {
            return Ok(());
        }
        assert_eq!(target, "b");
        let seal = *lock(&host.trusted)?;
        host.files.write("pending", &seal)?;
        assert_eq!(read_seal(&host.files)?, *expected);
        checkpoint("before")?;
        fs::rename("pending", "seal")?;
        checkpoint("after")
    })
}

fn worker(role: &str) -> io::Result<()> {
    let files = Copies::child()?;
    let guard = File::options().read(true).write(true).open("lock")?;
    if matches!(role, "rotate" | "revoke") {
        return writers::compete(role, files, &guard);
    }
    guard.try_lock()?;
    match role {
        "recover" => process::exit(recover(&files)?),
        "recover-pair" => process::exit(pair::recover(&files)?),
        "before" | "after" => {}
        _ => return Err(io::Error::other("unknown recovery worker")),
    }
    let [base, revoked] = images()?;
    commit_locked(files, &base.seal(), &revoked, |stage| {
        if stage == role {
            return pause_at(stage);
        }
        Ok(())
    })?;
    Err(io::Error::other("writer exited without interruption"))
}

#[test]
fn restart_after_killed_writer() -> io::Result<()> {
    if let Some(role) = env::var_os(ROLE) {
        return worker(
            role.to_str()
                .ok_or_else(|| io::Error::other("invalid worker role"))?,
        );
    }
    let [base, revoked] = images()?;
    for (stage, expected, code) in [
        ("before", ACTIVE_SEAL, ACTIVE),
        ("after", REVOKED_SEAL, REVOKED),
    ] {
        let fixture = Fixture::new()?;
        let files = &fixture.0;
        let mut writer = fixture.start(stage)?;
        writer.wait_at(files, stage)?;
        let other = File::options()
            .read(true)
            .write(true)
            .open(files.path().join("lock"))?;
        assert!(matches!(other.try_lock(), Err(TryLockError::WouldBlock)));
        writer.0.kill()?;
        let status = writer.0.wait()?;
        assert!(!status.success());
        #[cfg(unix)]
        assert!(status.code().is_none());

        assert_eq!(files.read("a")?, base.as_bytes());
        assert_eq!(files.read("b")?, revoked.as_bytes());
        assert_eq!(
            read_seal(files)?,
            decode_hex::<32>(expected).map_err(io::Error::other)?
        );
        if stage == "before" {
            assert_eq!(files.read("pending")?, revoked.seal());
        } else {
            assert!(!files.path().join("pending").try_exists()?);
        }
        // The reader learns neither the interruption stage nor the expected seal.
        let mut reader = fixture.start("recover")?;
        assert_eq!(wait_for(|| reader.0.try_wait())?.code(), Some(code));
    }
    Ok(())
}

#[test]
fn invalid_seal_never_selects_a_copy() -> io::Result<()> {
    let fixture = Fixture::new()?;
    let files = &fixture.0;
    let [base, revoked] = images()?;
    files.write("b", revoked.as_bytes())?;
    files.write("pending", &revoked.seal())?;
    fs::remove_file(files.path().join("seal"))?;
    assert_eq!(
        recover(files).err().map(|e| e.kind()),
        Some(io::ErrorKind::InvalidData)
    );
    assert!(!files.path().join("seal").try_exists()?);
    let mut short = base.seal().to_vec();
    short.pop();
    let mut long = revoked.seal().to_vec();
    long.push(0);
    for invalid in [&short[..], &long[..], &[0; 32]] {
        files.write("seal", invalid)?;
        assert_eq!(
            recover(files).err().map(|e| e.kind()),
            Some(io::ErrorKind::InvalidData)
        );
        assert_eq!(files.read("seal")?, invalid);
    }
    assert_eq!(files.read("a")?, base.as_bytes());
    assert_eq!(files.read("b")?, revoked.as_bytes());
    assert_eq!(files.read("pending")?, revoked.seal());
    Ok(())
}

#[path = "mlkem_writers.rs"]
mod writers;

#[path = "mlkem_process_pair.rs"]
mod pair;
