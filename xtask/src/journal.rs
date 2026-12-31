//! H109. One public batch per command. Only the directly supervised child
//! opens the selected ledger. The caller supplies a separately retained floor.

mod validation;

use crate::{
    Result,
    history_vectors::Corpus,
    inventory::CORE,
    offline::Runner,
    policy, portable,
    session::{Worker, monitor},
    transfer_stream,
};
use std::{
    collections::BTreeSet,
    ffi::OsString,
    fs::{self, File},
    io::{self, IsTerminal, Read, Write},
    path::{Component, Path, PathBuf},
    process::{Command, Stdio},
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

pub(super) use validation::check;

const TEST: &str = "tests::transfer_history_cases::session::durable::store::persistent_command";
const USAGE: &str = "usage: cargo xtask journal [sample-a|sample-b|init ABSOLUTE_DIR|<status|a|b> ABSOLUTE_DIR <empty|a|b>]";
const A: &[u8] = b"QG106 A applied=2 duplicates=0 state=[500, 1800, 9]\n";
const B: &[u8] = b"QG106 B applied=1 duplicates=2 state=[0, 2300, 10]\n";

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
enum Last {
    Empty,
    A,
    B,
}

impl Last {
    fn name(self) -> &'static str {
        match self {
            Self::Empty => "empty",
            Self::A => "a",
            Self::B => "b",
        }
    }

    fn status(self) -> &'static [u8] {
        match self {
            Self::Empty => b"QG109 last=empty state=[2000, 300, 7]\n",
            Self::A => b"QG109 last=a state=[500, 1800, 9]\n",
            Self::B => b"QG109 last=b state=[0, 2300, 10]\n",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Action {
    Init,
    Status,
    A,
    B,
}

impl Action {
    fn name(self) -> &'static str {
        match self {
            Self::Init => "init",
            Self::Status => "status",
            Self::A => "a",
            Self::B => "b",
        }
    }

    fn payment(self) -> Option<(Last, &'static [u8])> {
        match self {
            Self::A => Some((Last::A, A)),
            Self::B => Some((Last::B, B)),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Report {
    Current(Last),
    Applied,
    Retry,
    Rejected(&'static str),
}

fn parse(action: Action, floor: Last, data: &[u8]) -> Result<Report> {
    for reason in [
        "length",
        "frame",
        "account",
        "signature",
        "sequence",
        "batch order",
        "corrupt",
        "rollback",
    ] {
        if data == format!("QG109 reject {reason}\n").as_bytes() {
            return Ok(Report::Rejected(reason));
        }
    }
    if let Some((target, ack)) = action.payment() {
        if floor <= target {
            match data.strip_suffix(ack) {
                Some(b"QG109 applied\n") if floor < target => return Ok(Report::Applied),
                Some(b"QG109 retry\n") => return Ok(Report::Retry),
                _ => (),
            }
        }
    } else {
        for last in [Last::Empty, Last::A, Last::B] {
            if last >= floor
                && (action == Action::Status || last == Last::Empty)
                && data == format!("QG109 {}\n", last.name()).as_bytes()
            {
                return Ok(Report::Current(last));
            }
        }
    }
    Err("unexpected ledger response".into())
}

fn destination(path: &Path) -> Result<PathBuf> {
    if !path.is_absolute() || path.components().any(|c| c == Component::ParentDir) {
        return Err("use an absolute ledger path without '..'".into());
    }
    // Resolve platform aliases such as /tmp before comparing with the
    // source tree, but never resolve a symlink at the requested leaf.
    let parent = path.parent().ok_or(USAGE)?.canonicalize()?;
    let dir = parent.join(path.file_name().ok_or(USAGE)?);
    let root = std::env::current_dir()?.canonicalize()?;
    if dir.starts_with(&root) || root.starts_with(&dir) {
        return Err("keep the ledger outside the source tree".into());
    }
    Ok(dir)
}

fn initialize(dir: &Path) -> Result<()> {
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    // Never repair, adopt or clean up an existing path. A failed init
    // requires investigation or a new directory name.
    builder.create(dir)?;
    builder.create(dir.join("trusted"))?;
    let mut marker = File::create_new(dir.join("format"))?;
    marker.write_all(b"QGenesis test ledger v1\n")?;
    marker.sync_all()?;
    #[cfg(unix)]
    {
        File::open(dir)?.sync_all()?;
        File::open(dir.parent().ok_or(USAGE)?)?.sync_all()?;
    }
    Ok(())
}

fn read_limit(input: impl Read, cap: u16) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    input.take(u64::from(cap) + 1).read_to_end(&mut bytes)?;
    if bytes.len() > usize::from(cap) {
        return Err("oversized ledger process output".into());
    }
    Ok(bytes)
}

fn operation(file: &Path, dir: &Path, action: Action, floor: Last, input: Stdio) -> Result<Report> {
    if CORE.iter().filter(|&&case| case == TEST).count() != 1 {
        return Err("missing or duplicate ledger command test".into());
    }
    if !dir.symlink_metadata()?.is_dir() || dir.canonicalize()? != dir {
        return Err("expected a dedicated ledger directory".into());
    }
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut worker = Worker(
        Command::new(file)
            .args([
                "--color",
                "never",
                "--test-threads=1",
                "--format",
                "pretty",
                "--exact",
                TEST,
            ])
            .current_dir(dir)
            .env_remove("QGENESIS_H108_COORDINATOR")
            .env_remove("QGENESIS_SESSION")
            .env("QGENESIS_LEDGER_PATH", dir)
            .env("QGENESIS_LEDGER_ACTION", action.name())
            .env("QGENESIS_LEDGER_FLOOR", floor.name())
            .stdin(input)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?,
    );
    let log = worker.0.stdout.take().ok_or("missing ledger log")?;
    let output = worker.0.stderr.take().ok_or("missing ledger report")?;
    // This child takes the lock itself. On timeout or malformed output
    // there is no detached writer waiting to commit behind our back.
    let (log, report) = thread::scope(|scope| -> Result<_> {
        let (cancel, receiver) = mpsc::channel();
        let guard = thread::Builder::new()
            .spawn_scoped(scope, move || monitor(worker, deadline, receiver))?;
        let result =
            read_limit(output, 128).and_then(|data| read_limit(log, 4096).map(|log| (log, data)));
        if result.is_err() {
            drop(cancel);
        }
        guard.join().map_err(|_| "ledger monitor failure")??;
        result
    })?;
    portable::passed(
        std::str::from_utf8(&log)?,
        &BTreeSet::from([TEST]),
        CORE.len() - 1,
    )?;
    parse(action, floor, &report)
}

fn execute(file: &Path, dir: &Path, action: Action, floor: Last, input: Stdio) -> Result<Report> {
    if action == Action::Init {
        initialize(dir)?;
    }
    let report = operation(file, dir, action, floor, input)?;
    if action == Action::Status || matches!(report, Report::Rejected(_)) {
        return Ok(report);
    }
    // A competing writer may already have committed B when we confirm A.
    // The B record must replay the entire A prefix under the same registration.
    let required = action.payment().map_or(Last::Empty, |(batch, _)| batch);
    let confirm = operation(file, dir, Action::Status, required, Stdio::null())?;
    if !matches!(confirm, Report::Current(last) if last >= required) {
        return Err("ledger changed or could not be recovered after commit".into());
    }
    Ok(report)
}

fn publish(action: Action, report: Report, mut out: impl Write) -> Result<()> {
    match report {
        Report::Rejected(reason) => return Err(format!("ledger refused: {reason}").into()),
        Report::Current(last) => out.write_all(last.status())?,
        Report::Applied | Report::Retry => {
            let (_, ack) = action.payment().ok_or("missing ledger batch")?;
            let header: &[u8] = if report == Report::Applied {
                b"QG109 applied\n"
            } else {
                b"QG109 retry\n"
            };
            out.write_all(header)?;
            out.write_all(ack)?;
        }
    }
    Ok(out.flush()?)
}

fn sample(which: Last, mut out: impl Write) -> Result<()> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .ok_or("missing repository root")?;
    policy::check_vectors(root)?;
    let mut bytes = Vec::with_capacity(17_135);
    transfer_stream::send(&Corpus::load()?, &mut bytes)?;
    let full: &[u8; 17_135] = bytes.as_slice().try_into()?;
    let (a, b) = full.split_at(6854);
    out.write_all(match which {
        Last::A => a,
        Last::B => b,
        Last::Empty => return Err(USAGE.into()),
    })?;
    Ok(out.flush()?)
}

fn request(args: &[OsString]) -> Result<(Action, Last, PathBuf)> {
    let (action, floor, dir) = match args {
        [init, dir] if init == "init" => (Action::Init, Last::Empty, dir),
        [op, dir, min] => {
            let action = match op.to_str() {
                Some("status") => Action::Status,
                Some("a") => Action::A,
                Some("b") => Action::B,
                _ => return Err(USAGE.into()),
            };
            let floor = match min.to_str() {
                Some("empty") => Last::Empty,
                Some("a") => Last::A,
                Some("b") => Last::B,
                _ => return Err(USAGE.into()),
            };
            (action, floor, dir)
        }
        _ => return Err(USAGE.into()),
    };
    Ok((action, floor, destination(Path::new(dir))?))
}

pub(super) fn run(args: &[OsString]) -> Result<()> {
    if args.is_empty() {
        let runner = Runner::new()?;
        check(runner.executable())?;
        return runner.finish();
    }
    if let [op] = args
        && (op == "sample-a" || op == "sample-b")
    {
        if io::stdout().is_terminal() {
            return Err("redirect binary stdout to a pipe or file".into());
        }
        return sample(
            if op == "sample-a" { Last::A } else { Last::B },
            io::stdout().lock(),
        );
    }
    let (action, floor, dir) = request(args)?;
    if !cfg!(unix) {
        return Err("persistent ledgers require local Unix file permissions".into());
    }
    let input = if action.payment().is_some() {
        if io::stdin().is_terminal() {
            return Err("redirect exactly one public batch to stdin and close the writer".into());
        }
        Stdio::inherit()
    } else {
        Stdio::null()
    };
    let runner = Runner::new()?;
    let result = execute(runner.executable(), &dir, action, floor, input)?;
    runner.finish()?;
    publish(action, result, io::stdout().lock())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scratch::Scratch;

    #[test]
    fn request_boundaries() -> Result<()> {
        let scratch = Scratch::new()?;
        let dir = scratch.path().join("public payments");
        let path = dir.as_os_str();
        assert_eq!(
            request(&["init".into(), path.into()])?,
            (Action::Init, Last::Empty, dir.clone())
        );
        for (action, floor) in [
            (Action::Status, Last::Empty),
            (Action::A, Last::A),
            (Action::B, Last::B),
        ] {
            assert_eq!(
                request(&[action.name().into(), path.into(), floor.name().into()])?,
                (action, floor, dir.clone())
            );
        }
        for invalid in [
            vec![],
            vec!["init".into()],
            vec!["status".into(), path.into()],
            vec!["a".into(), path.into(), "A".into()],
            vec!["reset".into(), path.into(), "empty".into()],
            vec!["init".into(), path.into(), "empty".into()],
            vec!["init".into(), "relative".into()],
            vec!["b".into(), path.into(), "a".into(), "extra".into()],
        ] {
            assert!(request(&invalid).is_err());
        }
        assert!(destination(&dir.join("../ledger")).is_err());
        assert!(destination(&std::env::current_dir()?.join("ledger")).is_err());
        assert!(!dir.try_exists()?);
        initialize(&dir)?;
        let marker = dir.join("format");
        assert_eq!(fs::read(&marker)?, b"QGenesis test ledger v1\n");
        fs::write(&marker, b"keep")?;
        assert!(initialize(&dir).is_err());
        assert_eq!(fs::read(marker)?, b"keep");
        Ok(())
    }

    #[test]
    fn strict_reports() -> Result<()> {
        let applied = b"QG109 applied\nQG106 A applied=2 duplicates=0 state=[500, 1800, 9]\n";
        let retry = b"QG109 retry\nQG106 B applied=1 duplicates=2 state=[0, 2300, 10]\n";
        assert_eq!(parse(Action::A, Last::Empty, applied)?, Report::Applied);
        assert_eq!(parse(Action::B, Last::B, retry)?, Report::Retry);
        assert_eq!(
            parse(Action::Status, Last::A, b"QG109 b\n")?,
            Report::Current(Last::B)
        );
        assert_eq!(
            parse(Action::Status, Last::B, b"QG109 reject rollback\n")?,
            Report::Rejected("rollback")
        );
        for (action, floor, data) in [
            (Action::B, Last::Empty, applied.as_slice()),
            (Action::A, Last::Empty, retry.as_slice()),
            (Action::A, Last::A, applied),
            (Action::A, Last::B, applied),
            (Action::Status, Last::Empty, retry),
            (Action::Status, Last::A, b"QG109 empty\n"),
            (Action::Init, Last::Empty, b"QG109 a\n"),
            (Action::B, Last::Empty, b"QG109 applied\n"),
            (Action::A, Last::Empty, b"QG109 reject other\n"),
            (Action::Status, Last::B, b"QG109 b\n\n"),
            (Action::Status, Last::Empty, b""),
        ] {
            assert!(parse(action, floor, data).is_err());
        }
        for n in 0..applied.len() {
            assert!(parse(Action::A, Last::Empty, applied.split_at(n).0).is_err());
        }
        assert!(parse(Action::A, Last::Empty, &[applied.as_slice(), b"x"].concat()).is_err());
        for cap in [128_u16, 4096] {
            assert_eq!(
                read_limit(io::repeat(1).take(u64::from(cap)), cap)?.len(),
                usize::from(cap)
            );
            let mut excess = io::repeat(1).take(u64::from(cap) + 2);
            assert!(read_limit(&mut excess, cap).is_err());
            assert_eq!(excess.limit(), 1);
        }
        Ok(())
    }

    #[test]
    fn samples_and_output() -> Result<()> {
        let corpus = Corpus::load()?;
        for (batch, rows) in [(Last::A, &[0, 1][..]), (Last::B, &[0, 2, 1][..])] {
            let mut data = Vec::new();
            sample(batch, &mut data)?;
            assert_eq!(data.len(), rows.len() * 3427);
            for (frame, &row) in data.as_chunks::<3427>().0.iter().zip(rows) {
                let (body, signature) = corpus.item(row)?;
                assert_eq!(frame.get(..4), Some(&b"\x00\x00\x0d\x5f"[..]));
                assert_eq!(frame.get(4..118), Some(body.as_slice()));
                assert_eq!(frame.get(118..), Some(signature.as_slice()));
            }
        }
        let mut out = Vec::new();
        assert!(publish(Action::B, Report::Rejected("rollback"), &mut out).is_err());
        assert!(out.is_empty());
        publish(Action::Status, Report::Current(Last::A), &mut out)?;
        assert_eq!(out, b"QG109 last=a state=[500, 1800, 9]\n");
        out.clear();
        publish(Action::B, Report::Retry, &mut out)?;
        assert_eq!(
            out,
            b"QG109 retry\nQG106 B applied=1 duplicates=2 state=[0, 2300, 10]\n"
        );
        assert!(publish(Action::A, Report::Applied, &mut &mut [0; 4][..]).is_err());
        Ok(())
    }
}
