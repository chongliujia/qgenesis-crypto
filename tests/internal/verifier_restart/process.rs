//! V92. Only the parent owns the current trust record. Keep it off disk.

use super::{
    deliver,
    std::{
        env, format,
        fs::{self, File},
        io::{self, Read, Write},
        path::{Path, PathBuf},
        process::{self, Child, Command, Stdio},
        thread,
        time::{Duration, Instant},
    },
};

const TEST: &str = "tests::verifier_restart::refresh_after_readback";
const WORKER: &str = "QGENESIS_V92_WORKER";

pub(super) struct Trust {
    pub(super) fields: [u8; 3],
    pub(super) seal: [u8; 32],
}

impl Trust {
    pub(super) fn receive() -> io::Result<Self> {
        let mut fields = [0; 3];
        let mut seal = [0; 32];
        let mut pipe = io::stdin().lock();
        pipe.read_exact(&mut fields)?;
        pipe.read_exact(&mut seal)?;
        Ok(Self { fields, seal })
    }
}

pub(super) fn worker_entry() -> io::Result<()> {
    if env::var_os(WORKER).is_some() {
        let dir = env::current_dir()?.canonicalize()?;
        let name = dir.file_name().and_then(|s| s.to_str());
        if dir.parent() != Some(&env::temp_dir().canonicalize()?)
            || !name.is_some_and(|s| s.starts_with("qg-v92-"))
        {
            return Err(io::Error::other("worker outside private directory"));
        }
        process::exit(deliver()?);
    }
    Ok(())
}

pub(super) struct Store(PathBuf);

impl Store {
    pub(super) fn new(body: &[u8; 114]) -> io::Result<Self> {
        let parent = env::temp_dir().canonicalize()?;
        let mut builder = fs::DirBuilder::new();
        builder.recursive(false);
        #[cfg(unix)]
        super::std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
        for attempt in 0..128 {
            let path = parent.join(format!("qg-v92-{}-{attempt}", process::id()));
            match builder.create(&path) {
                Ok(()) => {
                    let store = Self(path);
                    File::create_new(store.0.join("body"))?.write_all(body)?;
                    return Ok(store);
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e),
            }
        }
        Err(io::Error::other("no private directory"))
    }

    pub(super) fn write(&self, candidate: &[u8]) -> io::Result<()> {
        fs::write(self.0.join("record"), candidate)
    }

    fn start(&self, trust: &Trust) -> io::Result<Worker> {
        let child = Command::new(env::current_exe()?)
            .args(["--exact", TEST, "--test-threads=1"])
            .env(WORKER, "1")
            .current_dir(&self.0)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()?;
        let mut worker = Worker(child);
        worker.send(trust)?;
        Ok(worker)
    }

    pub(super) fn pending(&self, trust: &Trust) -> io::Result<Worker> {
        let mut worker = self.start(trust)?;
        let ready = self.0.join("ready");
        worker.wait(Some(&ready), None)?;
        fs::remove_file(ready)?;
        Ok(worker)
    }

    pub(super) fn reject(&self, trust: &Trust, code: i32) -> io::Result<()> {
        self.start(trust)?.finish(code)
    }
}

impl Drop for Store {
    fn drop(&mut self) {
        for name in ["record", "body", "ready"] {
            let _ = fs::remove_file(self.0.join(name));
        }
        let _ = fs::remove_dir(&self.0);
    }
}

pub(super) struct Worker(Child);

impl Worker {
    fn send(&mut self, record: &Trust) -> io::Result<()> {
        let pipe = self
            .0
            .stdin
            .as_mut()
            .ok_or_else(|| io::Error::other("missing pipe"))?;
        pipe.write_all(&record.fields)?;
        pipe.write_all(&record.seal)
    }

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
        Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "V92 worker timeout",
        ))
    }

    fn finish(mut self, code: i32) -> io::Result<()> {
        // Close the control pipe before waiting, even on a first-pass refusal.
        self.0.stdin = None;
        self.wait(None, Some(code))
    }

    pub(super) fn resume(mut self, latest: &Trust, code: i32) -> io::Result<()> {
        self.send(latest)?;
        self.finish(code)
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
