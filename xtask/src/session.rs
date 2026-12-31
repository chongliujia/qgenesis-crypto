//! H106 / H108. Exchange two public H75 batches with a private Rust receiver.
//! Only the truncated input closes its write end before the last report.

use crate::{
    Result, history_vectors::Corpus, inventory::CORE, portable, scratch::Scratch,
    signed_stream::write_frame, transfer_stream,
};
use std::{
    collections::BTreeSet,
    io::{self, BufRead, BufReader, IsTerminal, Read, Write},
    path::Path,
    process::{Child, Command, Stdio},
    sync::mpsc::{self, RecvTimeoutError},
    thread,
    time::{Duration, Instant},
};

// The wire receipts are identical. Bind the selected receiver to the exact
// libtest entry that must produce its separate success log.
#[derive(Clone, Copy)]
pub(super) struct Mode {
    name: &'static str,
    test: &'static str,
}

const RECEIVE: Mode = Mode {
    name: "receive",
    test: "tests::transfer_history_cases::session::open_pipe",
};
const DURABLE: Mode = Mode {
    name: "durable",
    test: "tests::transfer_history_cases::session::durable::persisted_pipe",
};

impl Mode {
    pub(super) fn parse(name: &str) -> Result<Self> {
        [RECEIVE, DURABLE]
            .into_iter()
            .find(|mode| mode.name == name)
            .ok_or_else(|| "usage: cargo xtask session [receive|durable]".into())
    }
}

const A: &[u8] = b"QG106 A applied=2 duplicates=0 state=[500, 1800, 9]\n";
const B: &[u8] = b"QG106 B applied=1 duplicates=2 state=[0, 2300, 10]\n";

#[derive(Debug, Eq, PartialEq)]
enum Outcome {
    Both,
    Rejected(usize, &'static str),
    Short(usize, usize),
}

// H110. Only the observed count comes from the receiver. The corresponding
// batch and required length are established locally by the transcript.
fn batch(index: usize) -> Result<(&'static str, usize)> {
    match index {
        0 => Ok(("A", 6854)),
        1 => Ok(("B", 10281)),
        _ => Err("unknown session batch".into()),
    }
}

fn rejection(index: usize, line: &[u8]) -> Result<Outcome> {
    let (name, limit) = batch(index)?;
    for why in ["frame", "signature", "account", "sequence"] {
        if line == format!("QG106 reject {why}\n").as_bytes() {
            return Ok(Outcome::Rejected(index, why));
        }
    }
    let prefix = format!("QG106 reject length {name} ");
    let digits = line
        .strip_prefix(prefix.as_bytes())
        .and_then(|tail| tail.strip_suffix(b"\n"))
        .ok_or("unexpected or missing session report")?;
    if !(1..=5).contains(&digits.len())
        || !digits.iter().all(u8::is_ascii_digit)
        || (digits.len() > 1 && digits.starts_with(b"0"))
    {
        return Err("invalid session count".into());
    }
    let n = std::str::from_utf8(digits)?.parse::<usize>()?;
    if n >= limit {
        return Err("invalid short count".into());
    }
    Ok(Outcome::Short(index, n))
}

fn confirm(expected: Outcome, result: Outcome) -> Result<()> {
    if result == expected {
        return Ok(());
    }
    if let Outcome::Short(index, n) = result {
        let (name, required) = batch(index)?;
        let status = Outcome::Rejected(index, "length");
        return Err(format!(
            "session expected {expected:?}, got {status:?}, batch {name} received {n} of {required} bytes"
        ).into());
    }
    Err(format!("session expected {expected:?}, got {result:?}").into())
}

fn publish(mut out: impl Write, line: &[u8]) -> Result<()> {
    out.write_all(line)?;
    out.flush()?;
    Ok(())
}

// The first receipt must reach the sender before it sends the second batch.
// Hold the last receipt until the process and its separate test log pass.
fn dialogue(
    input: impl Read,
    mut send: impl FnMut(usize) -> Result<()>,
    mut out: impl Write,
) -> Result<Outcome> {
    let mut input = BufReader::with_capacity(65, input);
    let mut line = Vec::with_capacity(65);
    let mut result = Outcome::Both;
    for (index, expected) in [A, B].into_iter().enumerate() {
        send(index)?;
        line.clear();
        if input.by_ref().take(65).read_until(b'\n', &mut line)? > 64 {
            return Err("oversized session report".into());
        }
        if line != expected {
            result = rejection(index, &line)?;
            break;
        }
        if index == 0 {
            publish(&mut out, A)?;
        }
    }
    if input.read(&mut [0])? != 0 {
        return Err("extra session report".into());
    }
    Ok(result)
}

pub(super) struct Worker(pub(super) Child);

impl Drop for Worker {
    fn drop(&mut self) {
        if !matches!(self.0.try_wait(), Ok(Some(_))) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

// Keep the child handle on a watchdog thread. Killing the test closes its pipe
// ends even if the calling thread is blocked on a read or a full input pipe.
pub(super) fn monitor(
    mut worker: Worker,
    deadline: Instant,
    cancel: mpsc::Receiver<()>,
) -> io::Result<()> {
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "session timed out"));
        }
        if let Some(status) = worker.0.try_wait()? {
            return if status.success() {
                Ok(())
            } else {
                Err(io::Error::other(format!(
                    "session test exited with {status}"
                )))
            };
        }
        if cancel.recv_timeout(left.min(Duration::from_millis(10)))
            != Err(RecvTimeoutError::Timeout)
        {
            // The caller is already returning a protocol or I/O failure.
            return Ok(());
        }
    }
}

fn check_log(mode: Mode, input: impl Read) -> Result<()> {
    let mut log = String::new();
    if input.take(4097).read_to_string(&mut log)? > 4096 {
        return Err("oversized session test log".into());
    }
    portable::passed(&log, &BTreeSet::from([mode.test]), CORE.len() - 1)
}

struct Probe<'a> {
    batches: [&'a [u8]; 2],
    expect: Outcome,
}

// Keep the directory owner outside the monitored process. If a stalled
// receiver is killed between batches its own destructors cannot clean up.
fn receiver(file: &Path, mode: Mode, storage: &Scratch) -> Command {
    let mut cmd = Command::new(file);
    cmd.args([
        "--color",
        "never",
        "--test-threads=1",
        "--format",
        "pretty",
        "--exact",
        mode.test,
    ])
    .env_remove("QGENESIS_H108_COORDINATOR")
    .env("QGENESIS_SESSION_LENGTH", "1")
    .env("QGENESIS_SESSION", mode.name);
    for key in ["TMPDIR", "TMP", "TEMP"] {
        cmd.env(key, storage.path());
    }
    cmd
}

fn run(file: &Path, mode: Mode, probe: Option<Probe<'_>>, mut out: impl Write) -> Result<()> {
    if CORE.iter().filter(|&&name| name == mode.test).count() != 1 {
        return Err("missing or duplicate session test registration".into());
    }
    let storage = Scratch::new()?;
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut worker = Worker(
        receiver(file, mode, &storage)
            .stdin(if probe.is_some() {
                Stdio::piped()
            } else {
                Stdio::inherit()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?,
    );
    let mut writer = worker.0.stdin.take();
    let log = worker.0.stdout.take().ok_or("missing test log pipe")?;
    let reports = worker
        .0
        .stderr
        .take()
        .ok_or("missing session report pipe")?;
    let result = thread::scope(|scope| -> Result<Outcome> {
        let (cancel, receiver) = mpsc::channel();
        let guard = thread::Builder::new()
            .spawn_scoped(scope, move || monitor(worker, deadline, receiver))?;
        let send = |index: usize| {
            if let Some(sample) = &probe {
                let &part = sample.batches.get(index).ok_or("unknown session batch")?;
                let pipe = writer.as_mut().ok_or("missing session sender")?;
                pipe.write_all(part)?;
                pipe.flush()?;
                if matches!(sample.expect, Outcome::Short(batch, _) if batch == index) {
                    drop(writer.take());
                }
            }
            Ok(())
        };
        let answer = dialogue(reports, send, &mut out)
            .and_then(|answer| check_log(mode, log).map(|()| answer));
        if answer.is_err() {
            drop(cancel);
        }
        guard.join().map_err(|_| "session monitor failed")??;
        answer
    })?;
    let expected = probe.map_or(Outcome::Both, |sample| sample.expect);
    confirm(expected, result)
}

// A must be sent while the pipe is open. Release B to the caller only
// after checking the test log, then let the caller recheck the source tree.
pub(super) fn receive(file: &Path, mode: Mode) -> Result<&'static [u8]> {
    if io::stdin().is_terminal() {
        return Err("redirect the two public batches to stdin".into());
    }
    run(file, mode, None, io::stdout().lock())?;
    Ok(B)
}

pub(super) fn check(file: &Path) -> Result<()> {
    let corpus = Corpus::load()?;
    exchanges(file, RECEIVE, &corpus)?;
    eprintln!("Rust session checks passed: 6 exchanges, both batch receipts without EOF");
    exchanges(file, DURABLE, &corpus)?;
    eprintln!("Rust durable session checks passed: 6 exchanges, both receipts after recovery");
    Ok(())
}

fn exchanges(file: &Path, mode: Mode, corpus: &Corpus) -> Result<()> {
    let mut frames = Vec::with_capacity(17_135);
    transfer_stream::send(corpus, &mut frames)?;
    let frames: &mut [u8; 17_135] = frames.as_mut_slice().try_into()?;
    let (a, b) = frames.split_at_mut(6854);
    let test = |first: &[u8], second: &[u8], expect| {
        run(
            file,
            mode,
            Some(Probe {
                batches: [first, second],
                expect,
            }),
            io::sink(),
        )
    };
    test(a, b, Outcome::Both)?;
    test(&[255; 4], &[], Outcome::Rejected(0, "frame"))?;
    let (last, short) = b.split_last_mut().ok_or("empty second batch")?;
    test(a, short, Outcome::Short(1, 10280))?;
    *last ^= 1;
    test(a, b, Outcome::Rejected(1, "signature"))?;
    // Both substitutions have valid signatures. One conflicts with sequence 7,
    // the other is a real retry of sequence 8 in the slot reserved for 7.
    for (index, reason) in [(3, "account"), (1, "sequence")] {
        let mut frame = Vec::with_capacity(3427);
        let (body, signature) = corpus.item(index)?;
        write_frame(&mut frame, body, signature)?;
        test(a, &frame, Outcome::Rejected(1, reason))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strict_transcript() -> Result<()> {
        let first = b"QG106 A applied=2 duplicates=0 state=[500, 1800, 9]\n".as_slice();
        let last = b"QG106 B applied=1 duplicates=2 state=[0, 2300, 10]\n".as_slice();
        let success = [first, last].concat();
        let mut calls = Vec::new();
        let mut live = Vec::new();
        let result = dialogue(
            success.as_slice(),
            |i| {
                calls.push(i);
                Ok(())
            },
            &mut live,
        )?;
        assert_eq!(result, Outcome::Both);
        assert_eq!(calls, [0, 1]);
        assert_eq!(live, first);
        assert_eq!(B, last);
        let parse = |data: &[u8]| dialogue(data, |_| Ok(()), io::sink());
        for len in 0..success.len() {
            assert!(parse(success.split_at(len).0).is_err());
        }
        for bytes in [
            [first, first].concat(),
            [last, first].concat(),
            [first, last, b"x"].concat(),
            [first, b"QG106 reject unknown\n"].concat(),
            [first, b"QG106 reject frame\r\n"].concat(),
            [first, b"QG106 reject length\n", last].concat(),
            [first, b"QG104 stream ok\n"].concat(),
        ] {
            assert!(parse(&bytes).is_err());
        }
        let mut huge = io::repeat(0).take(4096);
        assert!(dialogue(&mut huge, |_| Ok(()), io::sink()).is_err());
        assert_eq!(huge.limit(), 4096 - 65);
        assert_eq!(
            parse(b"QG106 reject frame\n")?,
            Outcome::Rejected(0, "frame")
        );
        assert_eq!(
            parse(&[first, b"QG106 reject length B 10280\n"].concat())?,
            Outcome::Short(1, 10280)
        );
        let log = success_log(RECEIVE.test);
        check_log(RECEIVE, log.as_bytes())?;
        assert!(check_log(RECEIVE, log.replace(RECEIVE.test, "other").as_bytes()).is_err());
        assert!(check_log(RECEIVE, log.repeat(2).as_bytes()).is_err());
        assert!(check_log(RECEIVE, io::repeat(b'\n')).is_err());
        Ok(())
    }

    #[test]
    fn short_batch_reports() -> Result<()> {
        let parse = |data: &[u8]| dialogue(data, |_| Ok(()), io::sink());
        for (index, name, limit, prefix) in [(0, "A", 6854, &[][..]), (1, "B", 10281, A)] {
            for n in [0, 1, 4096, limit - 1] {
                let line = format!("QG106 reject length {name} {n}\n");
                let got = parse(&[prefix, line.as_bytes()].concat())?;
                assert_eq!(got, Outcome::Short(index, n));
                let error = confirm(Outcome::Both, got)
                    .err()
                    .ok_or("accepted short input")?;
                assert_eq!(
                    error.to_string(),
                    format!(
                        "session expected Both, got Rejected({index}, \"length\"), batch {name} received {n} of {limit} bytes"
                    )
                );
            }
            for tail in [
                "",
                "00",
                "01",
                "+1",
                "-1",
                "1 ",
                " 1",
                "1\r",
                "1.0",
                "1 2",
                "99999",
                "999999",
                "18446744073709551616",
            ] {
                let line = format!("QG106 reject length {name} {tail}\n");
                assert!(parse(&[prefix, line.as_bytes()].concat()).is_err());
            }
            let exact = format!("QG106 reject length {name} {limit}\n");
            assert!(parse(&[prefix, exact.as_bytes()].concat()).is_err());
        }
        for bad in [
            b"QG106 reject length\n".as_slice(),
            b"QG106 reject length A 1",
            b"QG106 reject length B 0\n",
            b"QG106 reject length A 1\nx",
            b"QG106 reject length A 1\nQG106 reject length A 1\n",
            b"QG106 reject length A \xff\n",
            b"QG106 reject signature A 3\n",
        ] {
            assert!(parse(bad).is_err());
        }
        assert!(parse(&[A, b"QG106 reject length A 1\n"].concat()).is_err());
        assert!(parse(&[A, b"QG106 reject length B 10280\n", B].concat()).is_err());
        assert!(confirm(Outcome::Short(1, 10280), Outcome::Short(1, 1)).is_err());
        Ok(())
    }

    fn success_log(test: &str) -> String {
        format!(
            "running 1 test\ntest {test} ... ok\ntest result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; {} filtered out; finished in 0s\n",
            CORE.len() - 1
        )
    }

    #[test]
    fn session_mode_binding() -> Result<()> {
        let live = "tests::transfer_history_cases::session::open_pipe";
        let disk = "tests::transfer_history_cases::session::durable::persisted_pipe";
        for (name, own, other) in [("receive", live, disk), ("durable", disk, live)] {
            let mode = Mode::parse(name)?;
            assert_eq!(mode.name, name);
            assert_eq!(mode.test, own);
            let storage = Scratch::new()?;
            let command = receiver(Path::new("test"), mode, &storage);
            assert!(command.get_envs().any(
                |(k, v)| k == "QGENESIS_SESSION_LENGTH" && v == Some(std::ffi::OsStr::new("1"))
            ));
            for key in ["TMPDIR", "TMP", "TEMP"] {
                assert!(
                    command
                        .get_envs()
                        .any(|(k, v)| k == key && v == Some(storage.path().as_os_str()))
                );
            }
            check_log(mode, success_log(own).as_bytes())?;
            assert!(check_log(mode, success_log(other).as_bytes()).is_err());
        }
        for bad in ["", "Durable", "durable ", "receive\n", "persisted_pipe"] {
            assert!(Mode::parse(bad).is_err());
        }
        Ok(())
    }

    #[test]
    fn worker_status_and_timeout() -> Result<()> {
        let run = |arg: &str, limit| -> Result<_> {
            let storage = Scratch::new()?;
            let ledger = storage.path().join("batch-a");
            std::fs::write(&ledger, b"public sample")?;
            let process = Worker(
                Command::new(std::env::current_exe()?)
                    .arg(arg)
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn()?,
            );
            let (_sender, receiver) = mpsc::channel();
            let result = monitor(process, Instant::now() + limit, receiver);
            drop(storage);
            assert!(!ledger.try_exists()?);
            Ok(result)
        };
        let limit = Duration::from_secs(30);
        run("--list", limit)??;
        assert_eq!(
            run("--invalid-test-option", limit)?.err().map(|e| e.kind()),
            Some(io::ErrorKind::Other)
        );
        assert_eq!(
            run("--list", Duration::ZERO)?.err().map(|e| e.kind()),
            Some(io::ErrorKind::TimedOut)
        );
        Ok(())
    }
}
