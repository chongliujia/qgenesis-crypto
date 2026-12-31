//! H109. One supervised process reads a batch, locks the ledger,
//! replays its signed history and returns the original batch receipt.

#[cfg(unix)]
use super::std::os::unix::fs::MetadataExt;
use super::{
    Batch::{self, A, B},
    Corpus, FRAME, Failure, File, INVALID, LOCK, ORDER, PENDING, Read, Reply, SELECTED, Site,
    Stage, Vec, Write, fs, initialize, io, read,
    std::{env, path::Path, vec},
    stream, under_lock, unexpected,
};

const TEST: &str = "tests::transfer_history_cases::session::durable::store::persistent_command";
const FORMAT: &[u8] = b"QGenesis test ledger v1\n";

#[derive(Clone, Copy)]
enum Action {
    Init,
    Status,
    Submit(Batch),
}

fn selected_command() -> io::Result<(Action, Option<Batch>)> {
    let exact = env::args_os()
        .zip(env::args_os().skip(1))
        .any(|(flag, name)| flag == "--exact" && name == TEST);
    let dir = env::current_dir()?.canonicalize()?;
    if !cfg!(unix)
        || !exact
        || env::var_os("QGENESIS_LEDGER_PATH").as_deref() != Some(dir.as_os_str())
    {
        return Err(io::Error::other("unexpected ledger invocation"));
    }
    let floor = match env::var("QGENESIS_LEDGER_FLOOR").as_deref() {
        Ok("empty") => None,
        Ok("a") => Some(A),
        Ok("b") => Some(B),
        _ => return Err(io::Error::other("invalid ledger minimum")),
    };
    let action = match env::var("QGENESIS_LEDGER_ACTION").as_deref() {
        Ok("init") if floor.is_none() => Action::Init,
        Ok("status") => Action::Status,
        Ok("a") => Action::Submit(A),
        Ok("b") => Action::Submit(B),
        _ => return Err(io::Error::other("invalid ledger operation")),
    };
    Ok((action, floor))
}

// A finite command accepts exactly one whole batch. The extra byte probes
// for trailing input. Never wait for the peer while holding the ledger lock.
fn receive(batch: Batch, mut input: impl Read) -> io::Result<Option<Vec<u8>>> {
    let size = batch.plan().len() * FRAME;
    let mut bytes = vec![0; size + 1];
    let mut used = 0;
    for _ in 0..size + 1 + 4096 {
        let available = bytes
            .get_mut(used..)
            .ok_or_else(|| unexpected("read offset"))?;
        let n = available.len().min(4096);
        match input.read(available.split_at_mut(n).0) {
            Ok(0) if used == size => {
                bytes.truncate(size);
                return Ok(Some(bytes));
            }
            Ok(0) => return Ok(None),
            Ok(count) if count <= n => {
                used += count;
                if used > size {
                    return Ok(None);
                }
            }
            Ok(_) => return Err(unexpected("invalid read size")),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => (),
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::other("ledger read budget exhausted"))
}

// The caller protects directory and lock identities against replacement.
// Reject unexpected objects before opening them, including dormant candidates.
fn metadata(path: &Path) -> Result<fs::Metadata, Failure> {
    match path.symlink_metadata() {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Err(INVALID),
        other => Ok(other?),
    }
}

fn private_directory(path: &Path) -> Result<(), Failure> {
    let info = metadata(path)?;
    if !info.is_dir() {
        return Err(INVALID);
    }
    #[cfg(unix)]
    if info.mode() & 0o777 != 0o700 {
        return Err(INVALID);
    }
    Ok(())
}

fn regular(path: &Path) -> Result<(), Failure> {
    let info = metadata(path)?;
    if !info.is_file() {
        return Err(INVALID);
    }
    #[cfg(unix)]
    if info.nlink() != 1 {
        return Err(INVALID);
    }
    Ok(())
}

fn layout(dir: &Path, fresh: bool) -> Result<(), Failure> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        match entry.file_name().to_str() {
            Some("format" | "trusted") => (),
            Some("batch-a" | "batch-b") if !fresh => regular(&entry.path())?,
            _ => return Err(INVALID),
        }
    }
    for entry in fs::read_dir(dir.join("trusted"))? {
        let entry = entry?;
        match entry.file_name().to_str() {
            Some("lock" | "head" | "pending") if !fresh => regular(&entry.path())?,
            _ => return Err(INVALID),
        }
    }
    Ok(())
}

fn transact(
    dir: &Path,
    action: Action,
    floor: Option<Batch>,
    bytes: &[u8],
) -> Result<Reply, Failure> {
    private_directory(dir)?;
    private_directory(&dir.join("trusted"))?;
    let marker = dir.join("format");
    regular(&marker)?;
    if read(&marker, FORMAT.len())? != FORMAT {
        return Err(INVALID);
    }
    if matches!(action, Action::Init) {
        // The host exclusively created this site. Missing committed state
        // is never permission to initialize over surviving ledger files.
        layout(dir, true)?;
        initialize(dir)?;
    }
    let path = dir.join(LOCK);
    regular(&path)?;
    let mut lock = File::options().read(true).write(true).open(path)?;
    lock.lock()?;
    let mut magic = [0; 4];
    if lock.metadata()?.len() != 4 {
        return Err(INVALID);
    }
    lock.read_exact(&mut magic)?;
    if &magic != b"H108" {
        return Err(INVALID);
    }
    // All changes to mutable names by cooperating processes are serialized.
    layout(dir, false)?;
    let batch = match action {
        Action::Submit(batch) => Some(batch),
        _ => None,
    };
    under_lock(dir, batch, bytes, Stage::Run, floor)
}

fn execute(
    dir: &Path,
    action: Action,
    floor: Option<Batch>,
    input: impl Read,
) -> io::Result<Reply> {
    let bytes = if let Action::Submit(batch) = action {
        let Some(bytes) = receive(batch, input)? else {
            return Ok(Reply::Rejected("length"));
        };
        bytes
    } else {
        Vec::new()
    };
    match transact(dir, action, floor, &bytes) {
        Ok(reply) => Ok(reply),
        Err(Failure::Refused(_)) => Ok(Reply::Corrupt),
        Err(Failure::Io(e)) => Err(e),
    }
}

fn report(mut out: impl Write, action: Action, reply: Reply) -> io::Result<()> {
    match (action, reply) {
        (Action::Init | Action::Status, Reply::Empty) => out.write_all(b"QG109 empty\n")?,
        (Action::Status, Reply::AtA) => out.write_all(b"QG109 a\n")?,
        (Action::Status, Reply::AtB) => out.write_all(b"QG109 b\n")?,
        (Action::Submit(batch), Reply::Applied | Reply::Retry) => {
            if reply == Reply::Applied {
                out.write_all(b"QG109 applied\n")?;
            } else {
                out.write_all(b"QG109 retry\n")?;
            }
            out.write_all(batch.ack())?;
        }
        (_, Reply::Rejected(reason)) => writeln!(out, "QG109 reject {reason}")?,
        (_, Reply::Corrupt) => out.write_all(b"QG109 reject corrupt\n")?,
        _ => return Err(unexpected("ledger reply mismatch")),
    }
    out.flush()
}

// Regression sites are temporary. A host-selected directory never owns a
// Site guard, so dropping the receiving process cannot erase the ledger.
struct Fixture(Site);

impl Fixture {
    fn new() -> io::Result<Self> {
        let fixture = Self(Site::new()?);
        let dir = fixture.0.dir();
        for name in [LOCK, SELECTED] {
            fs::remove_file(dir.join(name))?;
        }
        fs::write(dir.join("format"), b"QGenesis test ledger v1\n")?;
        Ok(fixture)
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        for name in ["format", "extra", "trusted/extra"] {
            let _ = fs::remove_file(self.0.dir().join(name));
        }
    }
}

#[test]
fn persistent_command() -> io::Result<()> {
    if env::var_os("QGENESIS_LEDGER_ACTION").is_some() {
        let (action, floor) = selected_command()?;
        let reply = execute(Path::new("."), action, floor, io::stdin().lock())?;
        return report(io::stderr().lock(), action, reply);
    }
    let site = Fixture::new()?;
    let dir = site.0.dir();
    let bytes = stream(&Corpus::load().map_err(unexpected)?, &ORDER).map_err(unexpected)?;
    let (a, b) = bytes.split_at(6854);
    let mut feedback = Vec::new();
    let mut command = |action, input: &[u8]| {
        let reply = execute(dir, action, None, input)?;
        report(&mut feedback, action, reply)
    };
    command(Action::Init, &[])?;
    command(Action::Submit(A), a)?;
    command(Action::Status, &[])?;
    command(Action::Submit(A), a)?;
    command(Action::Submit(B), b)?;
    command(Action::Submit(B), b)?;
    command(Action::Status, &[])?;
    command(Action::Submit(A), a)?;
    command(Action::Init, &[])?;
    command(Action::Status, &[])?;
    assert_eq!(
        feedback,
        b"QG109 empty\n\
          QG109 applied\nQG106 A applied=2 duplicates=0 state=[500, 1800, 9]\n\
          QG109 a\n\
          QG109 retry\nQG106 A applied=2 duplicates=0 state=[500, 1800, 9]\n\
          QG109 applied\nQG106 B applied=1 duplicates=2 state=[0, 2300, 10]\n\
          QG109 retry\nQG106 B applied=1 duplicates=2 state=[0, 2300, 10]\n\
          QG109 b\nQG109 reject batch order\nQG109 reject corrupt\nQG109 b\n"
    );
    assert!(report(io::sink(), Action::Status, Reply::Applied).is_err());
    Ok(())
}

#[test]
fn minimum_checkpoint() -> io::Result<()> {
    let site = Fixture::new()?;
    let dir = site.0.dir();
    let bytes = stream(&Corpus::load().map_err(unexpected)?, &ORDER).map_err(unexpected)?;
    let (a, b) = bytes.split_at(6854);
    let run = |action, floor, input: &[u8]| execute(dir, action, floor, input);
    let rollback = Reply::Rejected("rollback");
    assert_eq!(run(Action::Init, None, &[])?, Reply::Empty);
    assert_eq!(run(Action::Submit(A), Some(A), a)?, rollback);
    assert!(!dir.join("batch-a").try_exists()?);
    assert_eq!(run(Action::Submit(A), None, a)?, Reply::Applied);
    let head = dir.join(SELECTED);
    let first = fs::read(&head)?;
    assert_eq!(run(Action::Submit(B), Some(A), b)?, Reply::Applied);
    assert_eq!(run(Action::Status, Some(B), &[])?, Reply::AtB);
    assert_eq!(run(Action::Submit(B), Some(A), b)?, Reply::Retry);
    let second = fs::read(&head)?;

    // Both histories are real and both selectors pass the local checksum.
    fs::write(&head, &first)?;
    fs::write(dir.join(PENDING), &second)?;
    assert_eq!(run(Action::Status, Some(B), &[])?, rollback);
    assert_eq!(run(Action::Submit(B), Some(B), b)?, rollback);
    assert_eq!(fs::read(&head)?, first);
    assert_eq!(fs::read(dir.join(PENDING))?, second);
    assert_eq!(run(Action::Status, Some(A), &[])?, Reply::AtA);
    fs::write(dir.join("batch-a"), b"damaged")?;
    assert_eq!(run(Action::Status, Some(B), &[])?, Reply::Corrupt);
    Ok(())
}

#[test]
fn store_layout() -> io::Result<()> {
    let site = Fixture::new()?;
    let dir = site.0.dir();
    let init = || execute(dir, Action::Init, None, io::empty());
    let status = || execute(dir, Action::Status, None, io::empty());
    for name in ["batch-a", "batch-b", PENDING, "extra", "trusted/extra"] {
        let path = dir.join(name);
        fs::write(&path, b"keep")?;
        assert_eq!(init()?, Reply::Corrupt);
        assert_eq!(fs::read(&path)?, b"keep");
        fs::remove_file(path)?;
    }
    assert_eq!(init()?, Reply::Empty);
    for name in ["extra", "trusted/extra"] {
        let path = dir.join(name);
        fs::write(&path, b"unexpected")?;
        assert_eq!(status()?, Reply::Corrupt);
        fs::remove_file(path)?;
    }
    for (name, content) in [
        ("format", &b"QGenesis test ledger v2\n"[..]),
        (LOCK, b"H108+"),
        (LOCK, b"H107"),
        (LOCK, b"H10"),
        (SELECTED, b""),
    ] {
        let path = dir.join(name);
        let original = fs::read(&path)?;
        fs::write(&path, content)?;
        assert_eq!(status()?, Reply::Corrupt);
        fs::remove_file(&path)?;
        assert_eq!(status()?, Reply::Corrupt);
        fs::write(path, original)?;
    }
    #[cfg(unix)]
    check_paths(dir)?;
    assert_eq!(status()?, Reply::Empty);
    Ok(())
}

#[cfg(unix)]
fn check_paths(dir: &Path) -> io::Result<()> {
    use super::std::os::unix::fs::{PermissionsExt, symlink};
    let status = || execute(dir, Action::Status, None, io::empty());
    for path in [dir.to_path_buf(), dir.join("trusted")] {
        fs::set_permissions(&path, fs::Permissions::from_mode(0o750))?;
        assert_eq!(status()?, Reply::Corrupt);
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    }
    let selected = dir.join(SELECTED);
    let pending = dir.join(PENDING);
    let saved = fs::read(&selected)?;
    fs::hard_link(&selected, &pending)?;
    assert_eq!(status()?, Reply::Corrupt);
    fs::remove_file(&pending)?;
    fs::rename(&selected, &pending)?;
    symlink(&pending, &selected)?;
    assert_eq!(status()?, Reply::Corrupt);
    fs::remove_file(&selected)?;
    fs::rename(&pending, &selected)?;
    let dormant = dir.join("batch-a");
    symlink(&selected, &dormant)?;
    let corpus = Corpus::load().map_err(unexpected)?;
    let bytes = stream(&corpus, &[0, 1]).map_err(unexpected)?;
    assert_eq!(
        execute(dir, Action::Submit(A), None, bytes.as_slice())?,
        Reply::Corrupt
    );
    assert!(dormant.symlink_metadata()?.is_symlink());
    assert_eq!(fs::read(selected)?, saved);
    fs::remove_file(dormant)?;
    Ok(())
}

#[test]
fn exact_batch() -> io::Result<()> {
    let site = Fixture::new()?;
    let dir = site.0.dir();
    let bytes = stream(&Corpus::load().map_err(unexpected)?, &ORDER).map_err(unexpected)?;
    let (a, b) = bytes.split_at(6854);
    assert_eq!(execute(dir, Action::Init, None, io::empty())?, Reply::Empty);
    for (batch, part) in [(A, a), (B, b)] {
        let submit = Action::Submit(batch);
        let length = Reply::Rejected("length");
        let head = fs::read(dir.join(SELECTED))?;
        for end in [0, 1, part.len() - 1] {
            assert_eq!(execute(dir, submit, None, part.split_at(end).0)?, length);
        }
        let mut extra = part.chain(&b"xy"[..]);
        assert_eq!(execute(dir, submit, None, &mut extra)?, length);
        assert_eq!(extra.into_inner().1, b"y");
        assert_eq!(fs::read(dir.join(SELECTED))?, head);
        assert_eq!(execute(dir, submit, None, part)?, Reply::Applied);
    }
    struct OneByte<'a>(usize, &'a [u8]);
    impl Read for OneByte<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.0 > 0 {
                self.0 -= 1;
                return Err(io::ErrorKind::Interrupted.into());
            }
            self.1.read(buf.split_at_mut(1).0)
        }
    }
    assert_eq!(receive(A, OneByte(4096, a))?.as_deref(), Some(a));
    assert!(receive(A, OneByte(4097, a)).is_err());
    Ok(())
}
