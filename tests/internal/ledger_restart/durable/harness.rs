//! Exercise the same coordinator from each test. Only operation and cut point
//! cross the pipe, never the previously committed selection.

use super::{
    super::{
        PREFIX, initial_snapshot,
        process::Worker,
        std::{
            env, format,
            fs::{self, File},
            io::{self, Read},
            path::{Path, PathBuf},
            process::{self, Command, Stdio},
        },
    },
    Failure, Fixture, LOCK, Op, PENDING, Revoked, SELECTED, Stage, Three, Two, coordinate,
    expected, sync_dir, unexpected, write_new,
};

const TEST: &str = "tests::ledger_restart::durable::coordinator_exit_and_retry";
const ROLE: &str = "QGENESIS_H98_COORDINATOR";
const MARKER: &str = "paused";
const OPS: [Op; 4] = [Op::Probe, Op::Pay, Op::Revoke, Op::InvalidPay];
const STAGES: [Stage; 5] = [
    Stage::Run,
    Stage::Contended,
    Stage::History,
    Stage::BeforeCommit,
    Stage::Committed,
];

impl Stage {
    pub(super) fn at(self, point: Self) -> io::Result<()> {
        if self == point {
            File::create_new(MARKER)?;
            let mut signal = [0];
            io::stdin().read_exact(&mut signal)?;
            if signal != [1] {
                return Err(io::Error::other("bad resume signal"));
            }
        }
        Ok(())
    }
}

pub(super) fn worker_entry() -> io::Result<()> {
    if env::var_os(ROLE).is_none() {
        return Ok(());
    }
    let dir = env::current_dir()?.canonicalize()?;
    let name = dir.file_name().and_then(|part| part.to_str());
    if dir.parent() != Some(&env::temp_dir().canonicalize()?)
        || !name.is_some_and(|s| s.starts_with("qg-h98-"))
    {
        return Err(io::Error::other(
            "coordinator outside its private directory",
        ));
    }
    let mut request = [0; 2];
    io::stdin().read_exact(&mut request)?;
    let op = OPS
        .get(usize::from(request[0]))
        .ok_or_else(|| io::Error::other("unknown operation"))?;
    let stage = STAGES
        .get(usize::from(request[1]))
        .ok_or_else(|| io::Error::other("unknown stage"))?;
    match coordinate(&dir, *op, *stage) {
        Ok(code) | Err(Failure::Refused(code)) => process::exit(code),
        Err(Failure::Io(e)) => Err(e),
    }
}

pub(super) struct Site(PathBuf);

impl Site {
    pub(super) fn new() -> io::Result<Self> {
        let parent = env::temp_dir().canonicalize()?;
        let mut builder = fs::DirBuilder::new();
        #[cfg(unix)]
        super::super::std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
        // Retain the platform's non-recursive default explicitly for all targets.
        builder.recursive(false);
        for n in 0..128 {
            let path = parent.join(format!("qg-h98-{}-{n}", process::id()));
            match builder.create(&path) {
                Ok(()) => {
                    let site = Self(path);
                    builder.create(site.0.join("trusted"))?;
                    site.initialize().map_err(unexpected)?;
                    return Ok(site);
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e),
            }
        }
        Err(io::Error::other("no coordinator directory"))
    }

    fn initialize(&self) -> Result<(), Failure> {
        let fixture = Fixture::load().map_err(unexpected)?;
        let full = fixture.archive().map_err(unexpected)?;
        let prefix = full
            .get(..PREFIX)
            .ok_or_else(|| io::Error::other("initial history"))?;
        let [history, live] = Two.paths(&self.0);
        write_new(&self.0.join(LOCK), b"H98")?;
        write_new(&history, prefix)?;
        write_new(&live, &initial_snapshot()?)?;
        sync_dir(&self.0)?;
        write_new(&self.0.join(SELECTED), &expected(Two)?)?;
        sync_dir(&self.0.join("trusted"))?;
        Ok(())
    }

    pub(super) fn dir(&self) -> &Path {
        &self.0
    }

    fn spawn(&self, op: Op, stage: Stage) -> io::Result<Worker> {
        let mut worker = Worker::launch(
            Command::new(env::current_exe()?)
                .args(["--exact", TEST, "--test-threads=1"])
                .env(ROLE, "1")
                .current_dir(&self.0)
                .stdin(Stdio::piped())
                .stdout(Stdio::null()),
        )?;
        worker.send(&[op as u8, stage as u8])?;
        Ok(worker)
    }

    pub(super) fn park(&self, op: Op, stage: Stage) -> io::Result<Paused> {
        let mut worker = self.spawn(op, stage)?;
        worker.wait(Some(&self.0.join(MARKER)), None)?;
        Ok(Paused(worker))
    }

    pub(super) fn run(&self, op: Op, code: i32) -> io::Result<()> {
        self.spawn(op, Stage::Run)?.finish(code)
    }
}

impl Drop for Site {
    fn drop(&mut self) {
        for head in [Two, Three, Revoked] {
            for path in head.paths(&self.0) {
                let _ = fs::remove_file(path);
            }
        }
        for path in [MARKER, LOCK, PENDING, SELECTED] {
            let _ = fs::remove_file(self.0.join(path));
        }
        let _ = fs::remove_dir(self.0.join("trusted"));
        let _ = fs::remove_dir(&self.0);
    }
}

pub(super) struct Paused(Worker);

impl Paused {
    pub(super) fn kill(self) -> io::Result<()> {
        self.0.stop()
    }

    pub(super) fn release(&mut self) -> io::Result<()> {
        self.0.send(&[1])
    }

    pub(super) fn finish(self, code: i32) -> io::Result<()> {
        self.0.finish(code)
    }

    pub(super) fn resume(mut self, code: i32) -> io::Result<()> {
        self.release()?;
        self.finish(code)
    }
}
