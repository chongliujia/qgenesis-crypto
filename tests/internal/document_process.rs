//! F83. Parent-controlled public fixtures and deterministic process barriers.

use super::{
    Fixture, SIZE, deliver,
    std::{
        env, format,
        fs::{self, File, TryLockError},
        io::{self, BufReader, Read, Seek, SeekFrom, Write},
        path::{Path, PathBuf},
        process::{self, Child, Command, Stdio},
        thread,
        time::{Duration, Instant},
    },
};

const TEST: &str = "tests::document_store::restart_and_contending_writers";
const ROLE: &str = "QGENESIS_DOCUMENT_WORKER";

pub(super) fn worker_entry() -> io::Result<()> {
    if let Some(value) = env::var_os(ROLE) {
        let role = value
            .to_str()
            .ok_or_else(|| io::Error::other("worker role"))?;
        if !matches!(role, "before" | "after" | "written" | "contender" | "retry") {
            return Err(io::Error::other("unknown worker role"));
        }
        process::exit(deliver(role)?);
    }
    Ok(())
}

pub(super) fn exclusive(role: &str) -> io::Result<File> {
    let dir = env::current_dir()?.canonicalize()?;
    let label = dir.file_name().and_then(|name| name.to_str());
    if dir.parent() != Some(&env::temp_dir().canonicalize()?)
        || !label.is_some_and(|name| name.starts_with("qg-f83-"))
    {
        return Err(io::Error::other("worker outside private test directory"));
    }
    let mut lock = File::options().read(true).write(true).open("lock")?;
    let mut tag = [0; 4];
    lock.read_exact(&mut tag)?;
    if &tag != b"F83!" {
        return Err(io::Error::other("missing directory marker"));
    }
    if role == "contender" {
        if !matches!(lock.try_lock(), Err(TryLockError::WouldBlock)) {
            return Err(io::Error::other("missing lock contention"));
        }
        File::create_new("blocked")?;
    }
    lock.lock()?;
    Ok(lock)
}

pub(super) fn checkpoint(role: &str, point: &str) -> io::Result<()> {
    if role == point {
        File::create_new(point)?;
        let mut signal = [0];
        io::stdin().read_exact(&mut signal)?;
        if signal != [1] {
            return Err(io::Error::other("unexpected signal"));
        }
    }
    Ok(())
}

pub(super) struct Store(PathBuf);

impl Store {
    pub(super) fn new() -> io::Result<Self> {
        let parent = env::temp_dir().canonicalize()?;
        let mut builder = fs::DirBuilder::new();
        builder.recursive(false);
        #[cfg(unix)]
        super::std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
        for i in 0..128 {
            let path = parent.join(format!("qg-f83-{}-{i}", process::id()));
            match builder.create(&path) {
                Ok(()) => {
                    let files = Self(path);
                    fs::write(files.0.join("lock"), b"F83!")?;
                    fs::write(files.0.join("authority"), [b'E', 12])?;
                    files.input()?;
                    return Ok(files);
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e),
            }
        }
        Err(io::Error::other("no private test directory"))
    }

    pub(super) fn start(&self, role: &str) -> io::Result<Worker> {
        Command::new(env::current_exe()?)
            .args(["--exact", TEST, "--test-threads=1"])
            .env(ROLE, role)
            .current_dir(&self.0)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()
            .map(Worker)
    }

    pub(super) fn policy(&self, bytes: [u8; 2]) -> io::Result<()> {
        let mut file = File::options()
            .write(true)
            .read(true)
            .open(self.0.join("authority"))?;
        file.try_lock()?;
        file.write_all(&bytes)?;
        file.sync_all()
    }

    pub(super) fn input(&self) -> io::Result<()> {
        let mut file = File::create(self.0.join("input"))?;
        Fixture::load()
            .map_err(io::Error::other)?
            .write_message(&mut file)
    }

    pub(super) fn remove_input(&self) -> io::Result<()> {
        fs::remove_file(self.0.join("input"))
    }

    pub(super) fn shorten(&self, name: &str) -> io::Result<()> {
        File::options()
            .write(true)
            .open(self.0.join(name))?
            .set_len(17)
    }

    pub(super) fn still_short(&self) -> io::Result<()> {
        assert_eq!(fs::metadata(self.0.join("current"))?.len(), 17);
        Ok(())
    }

    pub(super) fn corrupt(&self, name: &str) -> io::Result<()> {
        let mut file = File::options().write(true).open(self.0.join(name))?;
        file.seek(SeekFrom::Start(SIZE - 1))?;
        file.write_all(&[0xfe])?;
        file.sync_all()
    }

    pub(super) fn absent(&self, name: &str) -> io::Result<()> {
        assert!(!self.0.join(name).try_exists()?);
        Ok(())
    }

    // Check the independent numeric definition, without the delivery code.
    pub(super) fn contents(&self, name: &str, last: u8) -> io::Result<()> {
        let mut input = BufReader::new(File::open(self.0.join(name))?);
        let mut word = [0; 4];
        for n in 0..=262_144_u32 {
            input.read_exact(&mut word)?;
            assert_eq!(u32::from_le_bytes(word), n);
        }
        let mut tail = [0; 3];
        input.read_exact(&mut tail)?;
        assert_eq!(tail, [0, 0xe2, last]);
        assert_eq!(input.read(&mut [0])?, 0);
        Ok(())
    }
}

impl Drop for Store {
    fn drop(&mut self) {
        for name in [
            "input",
            "lock",
            "authority",
            "pending",
            "current",
            "written",
            "before",
            "after",
            "blocked",
        ] {
            let _ = fs::remove_file(self.0.join(name));
        }
        let _ = fs::remove_dir(&self.0);
    }
}

pub(super) struct Worker(Child);

impl Worker {
    fn wait(&mut self, marker: Option<&Path>, expected: Option<i32>) -> io::Result<()> {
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
                return Ok(());
            }
            thread::sleep(Duration::from_millis(10));
        }
        Err(io::Error::new(io::ErrorKind::TimedOut, "worker timeout"))
    }

    pub(super) fn reached(&mut self, files: &Store, name: &str) -> io::Result<()> {
        self.wait(Some(&files.0.join(name)), None)
    }

    pub(super) fn finish(&mut self, code: i32) -> io::Result<()> {
        self.wait(None, Some(code))
    }

    pub(super) fn interrupt(&mut self) -> io::Result<()> {
        self.0.kill()?;
        let status = self.0.wait()?;
        assert!(!status.success());
        #[cfg(unix)]
        assert!(status.code().is_none());
        Ok(())
    }

    pub(super) fn resume(&mut self) -> io::Result<()> {
        self.0
            .stdin
            .take()
            .ok_or_else(|| io::Error::other("pipe"))?
            .write_all(&[1])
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
