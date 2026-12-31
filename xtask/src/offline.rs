//! T101 / D102 / H104. Feed a finite public sample to a private Rust test, offline.
//! The test process never receives the expected result.
use crate::{
    Result, evidence, history_vectors::Corpus, host_tests, inventory::CORE, policy, portable,
    review, scratch::Scratch, signature_interop::document, stack, transfer_interop,
    transfer_stream,
};
use std::{
    collections::BTreeSet,
    fs::{self, File},
    io::{self, IsTerminal, Write},
    path::PathBuf,
    process::{Command, Stdio},
};

#[derive(Clone, Copy)]
enum Input {
    Transfer,
    Stream,
    Document,
}

impl Input {
    fn parse(name: &str) -> Result<Self> {
        match name {
            "transfer" => Ok(Self::Transfer),
            "stream" => Ok(Self::Stream),
            "document" => Ok(Self::Document),
            _ => Err("usage: cargo xtask offline [transfer|stream|document]".into()),
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Transfer => "transfer",
            Self::Stream => "stream",
            Self::Document => "document",
        }
    }

    fn test(self) -> &'static str {
        match self {
            Self::Transfer => "tests::transfer_history_cases::offline_five_frames",
            Self::Stream => "tests::transfer_history_cases::fragmented::five_frames",
            Self::Document => "tests::file_receiver::offline_document",
        }
    }

    fn confirm(self, code: Option<i32>, stdout: &[u8], stderr: &[u8], expect: &str) -> Result<()> {
        if code != Some(0) {
            return Err(format!("{} test process failed: {code:?}", self.name()).into());
        }
        portable::passed(
            std::str::from_utf8(stdout)?,
            &BTreeSet::from([self.test()]),
            CORE.len() - 1,
        )?;
        const TX: &[&str] = &["ok", "length", "frame", "signature", "account", "sequence"];
        let (prefix, allowed): (_, &[&str]) = match self {
            Self::Transfer => ("QG101 transfer ", TX),
            Self::Stream => ("QG104 stream ", TX),
            Self::Document => ("QG102 document ", &["ok", "length", "signature"]),
        };
        if !allowed.contains(&expect) {
            return Err("invalid expected offline result".into());
        }
        let actual = std::str::from_utf8(stderr)?
            .strip_prefix(prefix)
            .and_then(|s| s.strip_suffix('\n'))
            .filter(|v| allowed.contains(v))
            .ok_or("missing or malformed offline report")?;
        if actual != expect {
            return Err(format!("{} replay: expected {expect}, got {actual}", self.name()).into());
        }
        Ok(())
    }
}

pub(super) struct Runner {
    root: PathBuf,
    manifest: Vec<u8>,
    scratch: Scratch,
    file: PathBuf,
}

impl Runner {
    pub(super) fn new() -> Result<Self> {
        let root = std::env::current_dir()?;
        let manifest = review::snapshot(&root)?;
        policy::check_vectors(&root)?;
        for input in [Input::Transfer, Input::Stream, Input::Document] {
            if CORE.iter().filter(|&&name| name == input.test()).count() != 1 {
                return Err("missing or duplicate offline test registration".into());
            }
        }
        let scratch = Scratch::new()?;
        let (host, _) = evidence::configuration(&root)?;
        let file = host_tests::build(&root, scratch.path(), &host)?;
        Ok(Self {
            root,
            manifest,
            scratch,
            file,
        })
    }

    pub(super) fn executable(&self) -> &std::path::Path {
        &self.file
    }

    fn execute(&self, input: Input, source: Stdio, expect: &str) -> Result<()> {
        let result = Command::new(&self.file)
            .args([
                "--color",
                "never",
                "--test-threads=1",
                "--format",
                "pretty",
                "--exact",
                input.test(),
            ])
            .env("QGENESIS_OFFLINE_REPLAY", input.name())
            .stdin(source)
            .output()?;
        if !result.status.success() {
            let mut log = io::stderr().lock();
            log.write_all(&result.stdout)?;
            log.write_all(&result.stderr)?;
        }
        input.confirm(result.status.code(), &result.stdout, &result.stderr, expect)
    }

    // Only internally generated cases are spooled. Redirected commands pass
    // their input descriptor directly to the bounded reader in the child.
    fn replay(&self, input: Input, bytes: &[u8], expect: &str) -> Result<()> {
        let path = self.scratch.path().join("sample");
        fs::write(&path, bytes)?;
        self.execute(input, File::open(path)?.into(), expect)
    }

    pub(super) fn transfer(&self, bytes: &[u8], expect: &str) -> Result<()> {
        self.replay(Input::Transfer, bytes, expect)?;
        self.replay(Input::Stream, bytes, expect)
    }

    pub(super) fn finish(self) -> Result<()> {
        if review::snapshot(&self.root)? != self.manifest {
            return Err("review inputs changed during offline replay".into());
        }
        Ok(())
    }
}

pub(super) fn check() -> Result<()> {
    let runner = Runner::new()?;
    let mut frames = Vec::with_capacity(17_135);
    transfer_stream::send(&Corpus::load()?, &mut frames)?;
    runner.transfer(&frames, "ok")?;
    for (kind, bad) in transfer_interop::malformed(&frames)? {
        runner.transfer(&bad, transfer_interop::native_rejection(kind)?)?;
    }
    // T101 checks total length first. H104 stops after the damaged header.
    let mut mixed = frames.clone();
    *mixed.first_mut().ok_or("missing frame")? ^= 1;
    mixed.push(0);
    runner.replay(Input::Transfer, &mixed, "length")?;
    runner.replay(Input::Stream, &mixed, "frame")?;

    // This is a genuine duplicate of payment 2, but payment 1 was due here.
    // I76 checks the fixed byte sequence as well as the live account state.
    const FRAME: usize = 3427;
    let frames: &mut [u8; 5 * FRAME] = frames.as_mut_slice().try_into()?;
    frames.copy_within(FRAME..2 * FRAME, 2 * FRAME);
    runner.transfer(frames, "sequence")?;

    let mut bytes = document::message();
    let file = |body: &[u8], expect: &str| runner.replay(Input::Document, body, expect);
    file(&bytes, "ok")?;
    bytes.push(0);
    file(&bytes, "length")?;
    bytes.pop().ok_or("missing probe byte")?;
    let last = bytes.pop().ok_or("empty document fixture")?;
    file(&bytes, "length")?;
    bytes.push(last ^ 1);
    file(&bytes, "signature")?;
    // Reuse the same optimized test build across all host checks.
    crate::session::check(&runner.file)?;
    crate::journal::check(&runner.file)?;
    stack::execute(&runner.file)?;
    runner.finish()?;
    eprintln!(
        "Rust stream checks passed: both receivers agreed on 10 cases and rejected a combined fault at the required stages"
    );
    eprintln!(
        "Rust offline checks passed: 10 transfer streams, 4 documents, 15 signature parameter sets"
    );
    Ok(())
}

pub(super) fn session(mode: Option<&str>) -> Result<()> {
    let mode = mode.map(crate::session::Mode::parse).transpose()?;
    let runner = Runner::new()?;
    let Some(mode) = mode else {
        crate::session::check(&runner.file)?;
        return runner.finish();
    };
    let last = crate::session::receive(&runner.file, mode)?;
    runner.finish()?;
    let mut out = io::stdout().lock();
    out.write_all(last)?;
    Ok(out.flush()?)
}

pub(super) fn run(mode: Option<&str>) -> Result<()> {
    let Some(name) = mode else {
        return check();
    };
    let input = Input::parse(name)?;
    if io::stdin().is_terminal() {
        return Err("redirect a finite public sample to stdin".into());
    }
    let runner = Runner::new()?;
    runner.execute(input, Stdio::inherit(), "ok")?;
    runner.finish()?;
    let mut out = io::stdout().lock();
    match input {
        Input::Transfer | Input::Stream => out.write_all(transfer_stream::REPORT)?,
        Input::Document => writeln!(out, "bytes=1048583 sha3-256={}", document::LONG)?,
    }
    out.flush()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn log(input: Input) -> String {
        format!(
            "running 1 test\ntest {} ... ok\n\ntest result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; {} filtered out; finished in 0.01s\n",
            input.test(),
            CORE.len() - 1
        )
    }

    #[test]
    fn exact_execution_and_verdict() -> Result<()> {
        for (input, tag, outcomes) in [
            (
                Input::Transfer,
                "QG101 transfer",
                &["ok", "length", "frame", "signature", "account", "sequence"][..],
            ),
            (
                Input::Stream,
                "QG104 stream",
                &["ok", "length", "frame", "signature", "account", "sequence"][..],
            ),
            (
                Input::Document,
                "QG102 document",
                &["ok", "length", "signature"][..],
            ),
        ] {
            let text = log(input);
            for &outcome in outcomes {
                let line = format!("{tag} {outcome}\n");
                let check = |code, stdout: &str, stderr: &str| {
                    input.confirm(code, stdout.as_bytes(), stderr.as_bytes(), outcome)
                };
                check(Some(0), &text, &line)?;
                for bad in [None, Some(1), Some(101)] {
                    assert!(check(bad, &text, &line).is_err());
                }
                for bad in [
                    String::new(),
                    text.replace(input.test(), "other"),
                    text.replace("1 test", "1 tests"),
                    text.replace("1 passed", "0 passed"),
                    text.replace("0 ignored", "1 ignored"),
                    text.replace(" filtered", "0 filtered"),
                    text.repeat(2),
                ] {
                    assert!(check(Some(0), &bad, &line).is_err());
                }
                for bad in [
                    String::new(),
                    line.repeat(2),
                    line.trim_end().to_string(),
                    line.replace(tag, "QG103"),
                    format!("{line}warning\n"),
                    format!("{tag} {}\n", if outcome == "ok" { "length" } else { "ok" }),
                ] {
                    assert!(check(Some(0), &text, &bad).is_err());
                }
            }
        }
        Ok(())
    }

    #[test]
    fn receivers_are_distinct() -> Result<()> {
        let stream = Input::parse("stream")?;
        let batch = Input::parse("transfer")?;
        assert_eq!(stream.name(), "stream");
        assert_eq!(
            stream.test(),
            "tests::transfer_history_cases::fragmented::five_frames"
        );
        let a = b"QG104 stream frame\n";
        let b = b"QG101 transfer length\n";
        let s = log(stream);
        let t = log(batch);
        stream.confirm(Some(0), s.as_bytes(), a, "frame")?;
        batch.confirm(Some(0), t.as_bytes(), b, "length")?;
        for (receiver, own, other, line, wrong, reason) in [
            (stream, &s, &t, a.as_slice(), b.as_slice(), "frame"),
            (batch, &t, &s, b.as_slice(), a.as_slice(), "length"),
        ] {
            assert!(
                receiver
                    .confirm(Some(0), other.as_bytes(), line, reason)
                    .is_err()
            );
            assert!(
                receiver
                    .confirm(Some(0), own.as_bytes(), wrong, reason)
                    .is_err()
            );
        }
        assert!(
            stream
                .confirm(Some(0), s.as_bytes(), b"QG101 transfer frame\n", "frame")
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn only_known_profiles() -> Result<()> {
        for bad in ["", "file", "document ", "Transfer", "all"] {
            assert!(Input::parse(bad).is_err());
        }
        for (name, bad) in [("document", "account"), ("transfer", "ok\nother")] {
            let input = Input::parse(name)?;
            assert_eq!(input.name(), name);
            let tag = if name == "transfer" { "QG101" } else { "QG102" };
            let line = format!("{tag} {name} {bad}\n");
            assert!(
                input
                    .confirm(Some(0), log(input).as_bytes(), line.as_bytes(), bad)
                    .is_err()
            );
        }
        Ok(())
    }
}
