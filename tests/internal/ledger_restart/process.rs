//! H95. Supervise one writer or reader at a time. No commit pointer on disk.

use super::{
    CONFIRMED, Failure, Fixture, Head, Pair, Revoked, SEAL, Three, Two, read,
    std::{
        env, format,
        fs::{self, File},
        io::{self, Read, Write},
        path::{Path, PathBuf},
        process::{self, Child, Command, Stdio},
        sync::Mutex,
        thread,
        time::{Duration, Instant},
    },
    unexpected, worker,
};

const TEST: &str = "tests::ledger_restart::pair_commit_and_restart";
const ROLE: &str = "QGENESIS_H95_WORKER";

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Cut {
    History,
    Pair,
    Mismatch,
    Committed,
    None,
}

pub(super) fn worker_entry() -> io::Result<()> {
    if env::var_os(ROLE).is_some() {
        let dir = env::current_dir()?.canonicalize()?;
        let name = dir.file_name().and_then(|s| s.to_str());
        if dir.parent() != Some(&env::temp_dir().canonicalize()?)
            || !name.is_some_and(|s| s.starts_with("qg-h95-"))
        {
            return Err(io::Error::other("worker outside private directory"));
        }
        let mut header = [0; 2];
        io::stdin().read_exact(&mut header)?;
        let [epoch, role] = header;
        let head = match epoch {
            21 => Two,
            22 => Three,
            23 => Revoked,
            _ => return Err(io::Error::other("invalid trusted head")),
        };
        if role > 1 {
            return Err(io::Error::other("invalid worker role"));
        }
        process::exit(worker(&dir, head, role == 1)?);
    }
    Ok(())
}

pub(super) fn stage(path: &Path, bytes: &[u8], marker: &str) -> io::Result<()> {
    {
        let mut file = File::create_new(path)?;
        file.write_all(bytes)?;
        file.sync_all()?;
    }
    assert_eq!(read(path, bytes.len()).map_err(unexpected)?, bytes);
    File::create_new(marker)?;
    let mut signal = [0];
    io::stdin().read_exact(&mut signal)?;
    if signal != [1] {
        return Err(io::Error::other("bad confirmation"));
    }
    Ok(())
}

pub(super) struct Store {
    dir: PathBuf,
    committed: Head,
}

impl Store {
    pub(super) fn new(prefix: &[u8], snapshot: &[u8; 127]) -> io::Result<Self> {
        let parent = env::temp_dir().canonicalize()?;
        let mut builder = fs::DirBuilder::new();
        builder.recursive(false);
        #[cfg(unix)]
        super::std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
        for attempt in 0..128 {
            let dir = parent.join(format!("qg-h95-{}-{attempt}", process::id()));
            match builder.create(&dir) {
                Ok(()) => {
                    let store = Self {
                        dir,
                        committed: Two,
                    };
                    let [journal, live] = Two.paths(&store.dir);
                    File::create_new(journal)?.write_all(prefix)?;
                    File::create_new(live)?.write_all(snapshot)?;
                    return Ok(store);
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e),
            }
        }
        Err(io::Error::other("no private directory"))
    }

    pub(super) fn dir(&self) -> &Path {
        &self.dir
    }

    fn start(&self, write: bool) -> io::Result<Worker> {
        let mut worker = Worker::launch(
            Command::new(env::current_exe()?)
                .args(["--exact", TEST, "--test-threads=1"])
                .env(ROLE, "1")
                .current_dir(&self.dir)
                .stdin(Stdio::piped())
                .stdout(Stdio::null()),
        )?;
        worker.send(&[self.committed.clock(), u8::from(write)])?;
        Ok(worker)
    }

    pub(super) fn probe(&self, code: i32) -> io::Result<()> {
        self.start(false)?.finish(code)
    }

    // Only the coordinator can start a writer. The previous child was
    // reaped before returning and a failed check leaves every file intact.
    pub(super) fn retry(&mut self, fixture: &Fixture) -> Result<(), Failure> {
        Pair::open(&self.dir, self.committed, fixture)?;
        let next = self.committed.next()?;
        for candidate in next.paths(&self.dir) {
            match fs::remove_file(candidate) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(e.into()),
            }
        }
        self.advance(fixture, Cut::None)?;
        Ok(())
    }

    pub(super) fn advance(&mut self, fixture: &Fixture, cut: Cut) -> io::Result<()> {
        let next = self.committed.next()?;
        let mut writer = self.start(true)?;
        writer.wait(Some(&self.dir.join("history")), None)?;
        if cut == Cut::History {
            assert!(!next.paths(&self.dir)[1].try_exists()?);
            return writer.stop();
        }
        writer.send(&[1])?;
        writer.wait(Some(&self.dir.join("pair")), None)?;
        if cut == Cut::Mismatch {
            let [_, prior] = self.committed.paths(&self.dir);
            let [_, candidate] = next.paths(&self.dir);
            fs::copy(prior, candidate)?;
        }
        match Pair::open(&self.dir, next, fixture) {
            Err(Failure::Refused(SEAL)) if cut == Cut::Mismatch => return writer.stop(),
            Err(e) => return Err(unexpected(e)),
            Ok(_) => assert!(cut != Cut::Mismatch),
        }
        if cut == Cut::Pair {
            return writer.stop();
        }
        // Both files have been independently recovered. This is the sole
        // commit point, even if the worker never receives confirmation.
        self.committed = next;
        if cut == Cut::Committed {
            return writer.stop();
        }
        writer.send(&[1])?;
        writer.finish(CONFIRMED)
    }
}

impl Drop for Store {
    fn drop(&mut self) {
        for head in [Two, Three, Revoked] {
            for path in head.paths(&self.dir) {
                let _ = fs::remove_file(path);
            }
        }
        for name in ["history", "pair"] {
            let _ = fs::remove_file(self.dir.join(name));
        }
        let _ = fs::remove_dir(&self.dir);
    }
}

pub(in crate::tests) struct Worker(pub(in crate::tests) Child);

impl Worker {
    pub(in crate::tests) fn launch(command: &mut Command) -> io::Result<Self> {
        Self::launch_with(|| command.spawn())
    }

    // Parallel ledger tests can stall during overlapping process launches
    // on translated Linux hosts. Release the guard before any pipe I/O or
    // waiting so children can still contend for the same on-disk lock.
    pub(super) fn launch_with(start: impl FnOnce() -> io::Result<Child>) -> io::Result<Self> {
        static START: Mutex<()> = Mutex::new(());
        let _guard = START
            .lock()
            .map_err(|_| io::Error::other("ledger launcher poisoned"))?;
        start().map(Self)
    }

    pub(in crate::tests) fn send(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.0
            .stdin
            .as_mut()
            .ok_or_else(|| io::Error::other("no pipe"))?
            .write_all(bytes)
    }

    pub(in crate::tests) fn wait(
        &mut self,
        marker: Option<&Path>,
        expected: Option<i32>,
    ) -> io::Result<()> {
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(60) {
            if let Some(status) = self.0.try_wait()? {
                if expected.is_some() && status.code() == expected {
                    return Ok(());
                }
                return Err(io::Error::other(format!(
                    "worker exited {status}, expected {expected:?}"
                )));
            }
            if let Some(path) = marker
                && path.try_exists()?
            {
                return fs::remove_file(path);
            }
            thread::sleep(Duration::from_millis(10));
        }
        Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "H95 worker timeout",
        ))
    }

    pub(in crate::tests) fn stop(mut self) -> io::Result<()> {
        self.0.kill()?;
        let status = self.0.wait()?;
        assert!(!status.success());
        #[cfg(unix)]
        assert!(status.code().is_none());
        Ok(())
    }

    pub(super) fn finish(mut self, code: i32) -> io::Result<()> {
        self.0.stdin = None;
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
