//! F72. A stable lock serializes all readers and writers across atomic replacement.

use super::std::{
    env, format,
    fs::{self, File, TryLockError},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    process::{self, Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};
use super::{COMMITTED, Event, Record, Reply, SIZE, START, expected_receipt, transfer};

const TEST: &str = "tests::verified_transfer::recovery::process::restart_and_serialized_writers";
const ROLE: &str = "QGENESIS_TRANSFER_WORKER";
const APPLIED: i32 = 81;
const DUPLICATE: i32 = 82;
const MISSING: i32 = 83;
const DAMAGED: i32 = 84;
const ROTATED: i32 = 85;
const INVALID_SIGNATURE: i32 = 86;
const ROLLBACK: i32 = 87;
const TRUNCATED: i32 = 88;
const WRONG_STAGE: i32 = 89;

fn read(path: &Path) -> io::Result<Record> {
    let mut bytes = [0; SIZE];
    let mut file = File::open(path)?;
    file.read_exact(&mut bytes)?;
    if file.read(&mut [0])? != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "trailing ledger data",
        ));
    }
    Record::decode(&bytes)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid ledger"))
}

fn pause(stage: &str) -> io::Result<()> {
    File::create_new(stage)?;
    // EOF stops the child if the parent exits unexpectedly.
    let mut signal = [0];
    io::stdin().read_exact(&mut signal)?;
    if stage != "resume" || signal != [1] {
        return Err(io::Error::other("unexpected resume"));
    }
    Ok(())
}

fn worker(role: &str) -> io::Result<i32> {
    let dir = env::current_dir()?.canonicalize()?;
    let label = dir.file_name().and_then(|s| s.to_str());
    if dir.parent() != Some(&env::temp_dir().canonicalize()?)
        || !label.is_some_and(|name| name.starts_with("qg-f72-"))
    {
        return Err(io::Error::other("worker outside private test directory"));
    }
    let mut lock = File::options().read(true).write(true).open("lock")?;
    let mut tag = [0; 4];
    lock.read_exact(&mut tag)?;
    if &tag != b"F72!" {
        return Err(io::Error::other("missing fixture marker"));
    }
    if role == "contender" {
        if !matches!(lock.try_lock(), Err(TryLockError::WouldBlock)) {
            return Err(io::Error::other("expected a live writer holding the lock"));
        }
        File::create_new("blocked")?;
    }
    lock.lock()?;
    let current = Path::new("current");
    let mut record = match read(current) {
        Ok(r) => r,
        Err(e) if role == "missing" && e.kind() == io::ErrorKind::NotFound => return Ok(MISSING),
        Err(e) if role == "damaged" && e.kind() == io::ErrorKind::InvalidData => {
            return Ok(DAMAGED);
        }
        Err(e) if role == "short" && e.kind() == io::ErrorKind::UnexpectedEof => {
            return Ok(TRUNCATED);
        }
        Err(e) => return Err(e),
    };
    let event = match role {
        "before" | "after" | "resume" | "contender" | "retry" | "mismatch" => Event::SignedA(14),
        "rotate" => Event::Rotate,
        "retired" => Event::SignedA(21),
        "rollback" => Event::SignedB(20),
        "new-key" => Event::SignedB(22),
        _ => {
            return Err(io::Error::other(
                "unexpected role or invalid record accepted",
            ));
        }
    };
    let reply = record.handle(event)?;
    let pending = Path::new("pending");
    if pending.try_exists()? {
        fs::remove_file(pending)?;
    }
    {
        let mut file = File::create_new(pending)?;
        file.write_all(&record.encode())?;
        file.sync_all()?;
    }
    if role == "mismatch" {
        // A self-consistent but stale write must not be acknowledged.
        fs::write(pending, Record { clock: 11, ..START }.encode())?;
    }
    if read(pending)? != record {
        if role == "mismatch" {
            return Ok(WRONG_STAGE);
        }
        return Err(io::Error::other("failed to stage exact ledger"));
    }
    if matches!(role, "before" | "resume") {
        pause(role)?;
    }
    fs::rename(pending, current)?;
    if role == "after" {
        pause(role)?;
    }
    use super::{Error, Failure::Verification};
    match reply {
        Reply::Applied(receipt) if receipt == expected_receipt()? => Ok(APPLIED),
        Reply::Duplicate(receipt) if receipt == expected_receipt()? => Ok(DUPLICATE),
        Reply::Rotated => Ok(ROTATED),
        Reply::Denied(Verification(Error::InvalidSignature)) => Ok(INVALID_SIGNATURE),
        Reply::Denied(Verification(Error::ClockRollback)) => Ok(ROLLBACK),
        _ => Err(io::Error::other("unexpected receipt or rejection")),
    }
}

struct Store(PathBuf);

impl Store {
    fn new() -> io::Result<Self> {
        let parent = env::temp_dir().canonicalize()?;
        let mut builder = fs::DirBuilder::new();
        builder.recursive(false);
        #[cfg(unix)]
        super::std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
        for i in 0..128 {
            let dir = parent.join(format!("qg-f72-{}-{i}", process::id()));
            match builder.create(&dir) {
                Ok(()) => {
                    let store = Self(dir);
                    fs::write(store.0.join("lock"), b"F72!")?;
                    fs::write(store.0.join("current"), START.encode())?;
                    return Ok(store);
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e),
            }
        }
        Err(io::Error::other("no private test directory"))
    }

    fn start(&self, role: &str) -> io::Result<Worker> {
        Command::new(env::current_exe()?)
            .args(["--exact", TEST, "--test-threads=1"])
            .env(ROLE, role)
            .current_dir(&self.0)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()
            .map(Worker)
    }
}

impl Drop for Store {
    fn drop(&mut self) {
        for name in [
            "current", "pending", "lock", "before", "after", "resume", "blocked",
        ] {
            let _ = fs::remove_file(self.0.join(name));
        }
        let _ = fs::remove_dir(&self.0);
    }
}

struct Worker(Child);

impl Worker {
    fn wait(&mut self, marker: Option<&Path>, code: Option<i32>) -> io::Result<()> {
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(30) {
            if let Some(status) = self.0.try_wait()? {
                // The nonzero sentinel also excludes a test filter matching zero tests.
                if code.is_some() && status.code() == code {
                    return Ok(());
                }
                return Err(io::Error::other(format!(
                    "worker exited {status}, expected {code:?}"
                )));
            }
            if let Some(path) = marker
                && path.try_exists()?
            {
                return Ok(());
            }
            thread::sleep(Duration::from_millis(10));
        }
        Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "ledger worker timeout",
        ))
    }

    fn finish(&mut self, code: i32) -> io::Result<()> {
        self.wait(None, Some(code))
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        if !matches!(self.0.try_wait(), Ok(Some(_))) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

fn race(stage: &str) -> io::Result<()> {
    let files = Store::new()?;
    let paid = Record {
        generation: 4,
        clock: 14,
        state: COMMITTED,
        posted: Some(transfer()),
    };
    let current = files.0.join("current");
    let pending = files.0.join("pending");
    let mut first = files.start(stage)?;
    first.wait(Some(&files.0.join(stage)), None)?;
    if stage == "after" {
        assert_eq!(read(&current)?, paid);
        assert!(!pending.try_exists()?);
    } else {
        assert_eq!(read(&current)?, START);
        assert_eq!(read(&pending)?, paid);
    }
    let mut other = files.start("contender")?;
    other.wait(Some(&files.0.join("blocked")), None)?;
    if stage == "resume" {
        first
            .0
            .stdin
            .take()
            .ok_or_else(|| io::Error::other("pipe"))?
            .write_all(&[1])?;
        first.finish(APPLIED)?;
    } else {
        first.0.kill()?;
        let exit = first.0.wait()?;
        assert!(!exit.success());
        #[cfg(unix)]
        assert!(exit.code().is_none());
    }
    other.finish(if stage == "before" {
        APPLIED
    } else {
        DUPLICATE
    })?;
    assert_eq!(read(&current)?, paid);
    assert!(!pending.try_exists()?);
    files.start("retry")?.finish(DUPLICATE)?;
    assert_eq!(read(&current)?, paid);
    if stage == "after" {
        for (role, code, clock) in [
            ("rotate", ROTATED, 20),
            ("retired", INVALID_SIGNATURE, 21),
            ("rollback", ROLLBACK, 21),
            ("new-key", DUPLICATE, 22),
        ] {
            files.start(role)?.finish(code)?;
            assert_eq!(
                read(&current)?,
                Record {
                    generation: 5,
                    clock,
                    ..paid
                }
            );
        }
    }
    Ok(())
}

#[test]
fn restart_and_serialized_writers() -> io::Result<()> {
    if let Some(role) = env::var_os(ROLE) {
        let role = role
            .to_str()
            .ok_or_else(|| io::Error::other("worker role"))?;
        process::exit(worker(role)?);
    }
    for stage in ["before", "after", "resume"] {
        race(stage)?;
    }
    let stale = Store::new()?;
    stale.start("mismatch")?.finish(WRONG_STAGE)?;
    assert_eq!(read(&stale.0.join("current"))?, START);
    assert_eq!(
        read(&stale.0.join("pending"))?,
        Record { clock: 11, ..START }
    );
    stale.start("retry")?.finish(APPLIED)?;
    assert_eq!(read(&stale.0.join("current"))?.state, COMMITTED);
    // A valid pending image never repairs a missing or corrupt authoritative file.
    let files = Store::new()?;
    let current = files.0.join("current");
    fs::rename(&current, files.0.join("pending"))?;
    files.start("missing")?.finish(MISSING)?;
    assert!(!current.try_exists()?);
    let mut bad = START.encode();
    bad[24] ^= 1;
    let mut long = START.encode().to_vec();
    long.push(0);
    for (role, code, bytes) in [
        ("damaged", DAMAGED, bad.as_slice()),
        ("damaged", DAMAGED, long.as_slice()),
        ("short", TRUNCATED, long.split_at(SIZE - 1).0),
    ] {
        fs::write(&current, bytes)?;
        files.start(role)?.finish(code)?;
        assert_eq!(fs::read(&current)?, bytes);
        assert_eq!(read(&files.0.join("pending"))?, START);
    }
    Ok(())
}
