//! H108. Rebuild the selected H107 journal in each cooperating process.
//! No data from the peer can name a file or choose a checkpoint.

#[path = "durable/cases.rs"]
mod cases;
#[path = "durable/harness.rs"]
mod harness;
#[path = "durable/store.rs"]
mod store;

use super::{
    Batch, Check, Corpus, FRAME, ORDER, SECOND, START, Session, THIRD,
    journal::{self, Journal},
    std::{
        self,
        fs::{self, File, TryLockError},
        io::{self, Read, Write},
        path::Path,
        vec::Vec,
    },
    stream,
};
use crate::tests::ledger_restart::{
    Failure,
    durable::{sync_dir, write_new},
    read,
};
use harness::Site;

const SELECTED: &str = "trusted/head";
const PENDING: &str = "trusted/pending";
const LOCK: &str = "trusted/lock";
const INVALID: Failure = Failure::Refused(108);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stage {
    Run,
    Contended,
    Data,
    BeforeCommit,
    Committed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Reply {
    Empty,
    AtA,
    AtB,
    Applied,
    Retry,
    Rejected(&'static str),
    Corrupt,
}

fn filename(batch: Batch) -> &'static str {
    match batch {
        Batch::A => "batch-a",
        Batch::B => "batch-b",
    }
}

fn unexpected<T: core::fmt::Debug>(error: T) -> io::Error {
    io::Error::other(std::format!("H108 failure: {error:?}"))
}

// Only the test supervisor creates a new site. An existing site with
// a missing selector or journal must never enter this path.
fn initialize(dir: &Path) -> io::Result<()> {
    write_new(&dir.join(LOCK), b"H108").map_err(unexpected)?;
    let empty = journal::head(None).map_err(unexpected)?;
    write_new(&dir.join(SELECTED), &empty).map_err(unexpected)?;
    sync_dir(&dir.join("trusted"))?;
    sync_dir(dir)
}

fn recover<'a>(
    dir: &Path,
    selector: &str,
    corpus: &'a Corpus,
) -> Result<(Option<Batch>, Journal<'a>), Failure> {
    let last = journal::decode(&read(&dir.join(selector), 38)?).map_err(|_| INVALID)?;
    let bytes = match last {
        Some(batch) => read(&dir.join(filename(batch)), journal::size(last))?,
        None => Vec::new(),
    };
    let live = Journal::restore(corpus, last, &bytes).map_err(|_| INVALID)?;
    let state = match last {
        None => START,
        Some(Batch::A) => SECOND,
        Some(Batch::B) => THIRD,
    };
    if live.state() != state || live.record() != bytes {
        return Err(INVALID);
    }
    Ok((last, live))
}

fn commit(
    dir: &Path,
    corpus: &Corpus,
    last: Option<Batch>,
    batch: Batch,
    record: &[u8],
    pause: Stage,
) -> Result<(), Failure> {
    let data = dir.join(filename(batch));
    let pending = dir.join(PENDING);
    // A valid transition never reuses the currently selected data file.
    for path in [&data, &pending] {
        match fs::remove_file(path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => (),
            other => other?,
        }
    }
    write_new(&data, record)?;
    sync_dir(dir)?;
    pause.at(Stage::Data)?;
    let next = Some(batch);
    write_new(&pending, &journal::head(next).map_err(unexpected)?)?;
    pause.at(Stage::BeforeCommit)?;

    // The currently committed prefix and the whole proposed replacement
    // must still verify under the lock. Never advance from a damaged base.
    if recover(dir, SELECTED, corpus)?.0 != last {
        return Err(INVALID);
    }
    let check = |selector| {
        let (version, restored) = recover(dir, selector, corpus)?;
        if version != next || restored.record() != record {
            return Err(INVALID);
        }
        Ok(())
    };
    check(PENDING)?;
    fs::rename(pending, dir.join(SELECTED))?;
    sync_dir(&dir.join("trusted"))?;
    pause.at(Stage::Committed)?;
    check(SELECTED)
}

fn locked(
    dir: &Path,
    request: Option<Batch>,
    bytes: &[u8],
    pause: Stage,
) -> Result<Reply, Failure> {
    let mut lock = File::options()
        .read(true)
        .write(true)
        .open(dir.join(LOCK))?;
    let mut magic = [0; 4];
    lock.read_exact(&mut magic)?;
    if &magic != b"H108" {
        return Err(io::Error::other("invalid lock file").into());
    }
    if pause == Stage::Contended {
        if !matches!(lock.try_lock(), Err(TryLockError::WouldBlock)) {
            return Err(io::Error::other("expected lock contention").into());
        }
        pause.at(Stage::Contended)?;
    }
    lock.lock()?;
    under_lock(dir, request, bytes, pause, None)
}

// H109 uses the same transition and readback with an external lower bound.
// Both callers must keep the stable file lock until this function returns.
fn under_lock(
    dir: &Path,
    request: Option<Batch>,
    bytes: &[u8],
    pause: Stage,
    floor: Option<Batch>,
) -> Result<Reply, Failure> {
    let corpus = Corpus::load().map_err(unexpected)?;
    let (last, mut live) = recover(dir, SELECTED, &corpus)?;
    if matches!(
        (last, floor),
        (None, Some(_)) | (Some(Batch::A), Some(Batch::B))
    ) {
        return Ok(Reply::Rejected("rollback"));
    }
    let Some(batch) = request else {
        return Ok(match last {
            None => Reply::Empty,
            Some(Batch::A) => Reply::AtA,
            Some(Batch::B) => Reply::AtB,
        });
    };
    match live.submit(batch, bytes) {
        Ok(true) => {
            commit(dir, &corpus, last, batch, live.record(), pause)?;
            Ok(Reply::Applied)
        }
        Ok(false) => Ok(Reply::Retry),
        Err(
            reason @ ("length" | "frame" | "signature" | "account" | "sequence" | "batch order"),
        ) => Ok(Reply::Rejected(reason)),
        Err(reason) => Err(unexpected(reason).into()),
    }
}

fn coordinate(dir: &Path, request: Option<Batch>, bytes: &[u8], pause: Stage) -> io::Result<Reply> {
    match locked(dir, request, bytes, pause) {
        Ok(reply) => Ok(reply),
        Err(Failure::Refused(_)) => Ok(Reply::Corrupt),
        Err(Failure::Io(e)) => Err(e),
    }
}

// Keep H106's early rejection on an open pipe. Forward only the exact
// bytes it read, never a reconstructed stream or a precomputed verdict.
struct Capture<'a, R> {
    source: &'a mut R,
    data: Vec<u8>,
}

impl<R: Read> Read for Capture<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.source.read(buf)?;
        let bytes = buf
            .get(..n)
            .ok_or_else(|| io::Error::other("invalid read"))?;
        self.data.extend_from_slice(bytes);
        Ok(n)
    }
}

fn serve(corpus: &Corpus, mut source: impl Read, mut out: impl Write) -> Check<()> {
    let site = Site::new().map_err(|_| "site initialization")?;
    let mut session = Session::new(corpus)?;
    for (batch, expected) in [(Batch::A, Reply::AtA), (Batch::B, Reply::AtB)] {
        let mut received = Capture {
            source: &mut source,
            data: Vec::with_capacity(batch.plan().len() * FRAME),
        };
        match session.receive(batch, &mut received, 14) {
            Ok(()) => (),
            Err(reason @ ("length" | "frame" | "signature" | "account" | "sequence")) => {
                return super::reject(
                    &mut out,
                    batch,
                    received.data.len(),
                    reason,
                    super::report_lengths(),
                );
            }
            Err(reason) => return Err(reason),
        }
        let result = site
            .run(Some(batch), &received.data)
            .map_err(|_| "worker failure")?;
        if result != Reply::Applied || site.run(None, &[]).map_err(|_| "probe failure")? != expected
        {
            return Err("commit not confirmed");
        }
        out.write_all(batch.ack())
            .and_then(|()| out.flush())
            .map_err(|_| "ack failure")?;
    }
    Ok(())
}

#[test]
fn persisted_pipe() -> Check<()> {
    harness::worker_entry().map_err(|_| "coordinator failure")?;
    let corpus = Corpus::load()?;
    if let Some(mode) = std::env::var_os("QGENESIS_SESSION") {
        if mode != "durable" {
            return Err("unknown session");
        }
        return serve(&corpus, io::stdin().lock(), io::stderr().lock());
    }
    let bytes = stream(&corpus, &ORDER)?;
    let mut input = bytes.as_slice().chain(&b"next"[..]);
    let mut output = Vec::new();
    serve(&corpus, &mut input, &mut output)?;
    assert_eq!(input.into_inner(), (&[][..], &b"next"[..]));
    assert_eq!(output, b"QG106 A applied=2 duplicates=0 state=[500, 1800, 9]\nQG106 B applied=1 duplicates=2 state=[0, 2300, 10]\n");
    Ok(())
}
