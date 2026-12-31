//! H108. Send only an operation, a pause point and the original public bytes.
//! A new worker must obtain the selected journal from disk on every operation.

use super::{
    Batch, LOCK, PENDING, Reply, SELECTED, Stage, coordinate, filename, initialize,
    std::{
        env, format,
        fs::{self, File},
        io::{self, Read, Write},
        path::{Path, PathBuf},
        process::{self, ChildStderr, Command, Stdio},
        sync::mpsc,
        thread,
        time::Duration,
        vec,
        vec::Vec,
    },
};
use crate::tests::ledger_restart::process::Worker;

const TEST: &str = "tests::transfer_history_cases::session::durable::persisted_pipe";
const ROLE: &str = "QGENESIS_H108_COORDINATOR";
const MARKER: &str = "paused";
const MAX_INPUT: usize = 10_282; // B plus one byte to exercise trailing data.
const OPS: [Option<Batch>; 3] = [None, Some(Batch::A), Some(Batch::B)];
const STAGES: [Stage; 5] = [
    Stage::Run,
    Stage::Contended,
    Stage::Data,
    Stage::BeforeCommit,
    Stage::Committed,
];
const REPLIES: [Reply; 12] = [
    Reply::Empty,
    Reply::AtA,
    Reply::AtB,
    Reply::Applied,
    Reply::Retry,
    Reply::Corrupt,
    Reply::Rejected("frame"),
    Reply::Rejected("length"),
    Reply::Rejected("signature"),
    Reply::Rejected("account"),
    Reply::Rejected("sequence"),
    Reply::Rejected("batch order"),
];

fn code<T: Copy + Eq>(table: &[T], value: T) -> io::Result<u8> {
    table
        .iter()
        .position(|item| *item == value)
        .and_then(|n| u8::try_from(n).ok())
        .ok_or_else(|| io::Error::other("unknown worker code"))
}

fn receipt(request: Option<Batch>, reply: Reply) -> io::Result<&'static [u8]> {
    match (request, reply) {
        (Some(batch), Reply::Applied | Reply::Retry) => Ok(batch.ack()),
        (None, Reply::Empty | Reply::AtA | Reply::AtB)
        | (Some(_), Reply::Rejected(_))
        | (_, Reply::Corrupt) => Ok(&[]),
        _ => Err(io::Error::other("unexpected worker result")),
    }
}

fn parse(request: Option<Batch>, bytes: &[u8]) -> io::Result<Reply> {
    let Some((&status, ack)) = bytes.split_first() else {
        return Err(io::Error::other("missing worker result"));
    };
    let reply = *REPLIES
        .get(usize::from(status))
        .ok_or_else(|| io::Error::other("unknown worker result"))?;
    if ack != receipt(request, reply)? {
        return Err(io::Error::other("incorrect batch receipt"));
    }
    Ok(reply)
}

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
        || !name.is_some_and(|s| s.starts_with("qg-h108-"))
    {
        return Err(io::Error::other("worker outside private directory"));
    }
    let mut header = [0; 4];
    io::stdin().read_exact(&mut header)?;
    let [op, pause, high, low] = header;
    let request = *OPS
        .get(usize::from(op))
        .ok_or_else(|| io::Error::other("unknown request"))?;
    let stage = *STAGES
        .get(usize::from(pause))
        .ok_or_else(|| io::Error::other("unknown pause point"))?;
    let size = usize::from(u16::from_be_bytes([high, low]));
    if size > MAX_INPUT || (request.is_none() && size != 0) {
        return Err(io::Error::other("invalid worker input size"));
    }
    let mut bytes = vec![0; size];
    io::stdin().read_exact(&mut bytes)?;
    let reply = coordinate(&dir, request, &bytes, stage)?;
    let ack = receipt(request, reply)?;
    let mut out = io::stderr().lock();
    out.write_all(&[code(&REPLIES, reply)?])?;
    out.write_all(ack)?;
    out.flush()?;
    process::exit(0);
}

// A complete batch can exceed the OS pipe capacity. Bound the write as well as
// the wait for the next marker. On timeout, dropping the worker kills the reader
// before the scope joins its writer, unblocking any outstanding write.
fn send(mut worker: Worker, bytes: &[u8]) -> io::Result<Worker> {
    if bytes.is_empty() {
        return Ok(worker);
    }
    let mut pipe = worker
        .0
        .stdin
        .take()
        .ok_or_else(|| io::Error::other("no worker stdin"))?;
    thread::scope(move |scope| {
        let (tx, rx) = mpsc::channel();
        thread::Builder::new().spawn_scoped(scope, move || {
            let result = pipe.write_all(bytes).map(|()| pipe);
            let _ = tx.send(result);
        })?;
        worker.0.stdin = Some(
            rx.recv_timeout(Duration::from_secs(60))
                .map_err(io::Error::other)??,
        );
        Ok(worker)
    })
}

pub(super) struct Site(PathBuf);

impl Site {
    pub(super) fn new() -> io::Result<Self> {
        let parent = env::temp_dir().canonicalize()?;
        let mut builder = fs::DirBuilder::new();
        builder.recursive(false);
        #[cfg(unix)]
        super::std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
        for n in 0..128 {
            let path = parent.join(format!("qg-h108-{}-{n}", process::id()));
            match builder.create(&path) {
                Ok(()) => {
                    if let Err(e) = builder.create(path.join("trusted")) {
                        let _ = fs::remove_dir(path);
                        return Err(e);
                    }
                    let site = Self(path);
                    initialize(site.dir())?;
                    return Ok(site);
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e),
            }
        }
        Err(io::Error::other("no private session directory"))
    }

    pub(super) fn dir(&self) -> &Path {
        &self.0
    }

    fn spawn(&self, request: Option<Batch>, bytes: &[u8], stage: Stage) -> io::Result<Paused> {
        if bytes.len() > MAX_INPUT || (request.is_none() && !bytes.is_empty()) {
            return Err(io::Error::other("invalid request size"));
        }
        let [high, low] = u16::try_from(bytes.len())
            .map_err(io::Error::other)?
            .to_be_bytes();
        let header = [code(&OPS, request)?, code(&STAGES, stage)?, high, low];
        let mut worker = Worker::launch(
            Command::new(env::current_exe()?)
                .args(["--exact", TEST, "--test-threads=1"])
                .env_remove("QGENESIS_SESSION")
                .env(ROLE, "1")
                .current_dir(&self.0)
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::piped()),
        )?;
        worker.send(&header)?;
        let worker = send(worker, bytes)?;
        Ok(Paused { worker, request })
    }

    pub(super) fn park(
        &self,
        request: Option<Batch>,
        bytes: &[u8],
        stage: Stage,
    ) -> io::Result<Paused> {
        if stage == Stage::Run {
            return Err(io::Error::other("missing pause point"));
        }
        let mut paused = self.spawn(request, bytes, stage)?;
        paused.worker.wait(Some(&self.0.join(MARKER)), None)?;
        Ok(paused)
    }

    pub(super) fn run(&self, request: Option<Batch>, bytes: &[u8]) -> io::Result<Reply> {
        self.spawn(request, bytes, Stage::Run)?.finish()
    }
}

impl Drop for Site {
    fn drop(&mut self) {
        for path in [
            MARKER,
            filename(Batch::A),
            filename(Batch::B),
            PENDING,
            SELECTED,
            LOCK,
        ] {
            let _ = fs::remove_file(self.0.join(path));
        }
        let _ = fs::remove_dir(self.0.join("trusted"));
        let _ = fs::remove_dir(&self.0);
    }
}

pub(super) struct Paused {
    worker: Worker,
    request: Option<Batch>,
}

impl Paused {
    fn output(&mut self) -> io::Result<ChildStderr> {
        self.worker
            .0
            .stderr
            .take()
            .ok_or_else(|| io::Error::other("no worker output"))
    }

    pub(super) fn kill(mut self) -> io::Result<()> {
        let mut out = self.output()?;
        self.worker.stop()?;
        if out.read(&mut [0])? != 0 {
            return Err(io::Error::other("reply before confirmation"));
        }
        Ok(())
    }

    pub(super) fn release(&mut self) -> io::Result<()> {
        self.worker.send(&[1])
    }

    pub(super) fn finish(mut self) -> io::Result<Reply> {
        self.worker.0.stdin = None;
        self.worker.wait(None, Some(0))?;
        let mut output = Vec::new();
        self.output()?.take(60).read_to_end(&mut output)?;
        if output.len() == 60 {
            return Err(io::Error::other("excess worker output"));
        }
        parse(self.request, &output)
    }

    pub(super) fn resume(mut self) -> io::Result<Reply> {
        self.release()?;
        self.finish()
    }
}

#[test]
fn worker_replies() -> io::Result<()> {
    let a = Some(Batch::A);
    let b = Some(Batch::B);
    // Keep the wire examples independent of the worker's status table and ACK encoder.
    let applied = b"\x03QG106 A applied=2 duplicates=0 state=[500, 1800, 9]\n";
    let retry = b"\x04QG106 B applied=1 duplicates=2 state=[0, 2300, 10]\n";
    assert_eq!(parse(a, applied)?, Reply::Applied);
    assert_eq!(parse(b, retry)?, Reply::Retry);
    assert_eq!(parse(None, &[0])?, Reply::Empty);
    assert_eq!(parse(None, &[2])?, Reply::AtB);
    assert_eq!(parse(b, &[5])?, Reply::Corrupt);
    assert_eq!(parse(a, &[8])?, Reply::Rejected("signature"));
    for n in 0..applied.len() {
        assert!(parse(a, applied.split_at(n).0).is_err());
    }
    let mut extra = applied.to_vec();
    extra.push(0);
    assert!(parse(a, &extra).is_err());
    assert!(parse(b, applied).is_err());
    assert!(parse(a, retry).is_err());
    assert!(parse(None, applied).is_err());
    assert!(parse(None, &[8]).is_err());
    assert!(parse(a, &[1]).is_err());
    assert!(parse(a, &[255]).is_err());
    assert!(parse(a, &[5, 0]).is_err());
    assert!(parse(a, &[8, 0]).is_err());
    Ok(())
}
