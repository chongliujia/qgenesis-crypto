//! Compare independent SHA3-256 reference clients against frozen public answers.

use crate::{Result, policy, scratch::Scratch};
use std::{
    env,
    fs::{self, File},
    io::Read,
    path::Path,
    process::{Command, Stdio},
};

const FILE: &str = "tests/vectors/sha3-256-interop.txt";
const FILE_LEN: usize = 1_447_780;
const ROWS: usize = 241;
const WIDTH: usize = 32;
const STREAM_LEN: usize = 716_413;
const MAX_MESSAGE: usize = 13_836;
const MAX_OUTPUT: usize = ROWS * WIDTH;
const RUST_TEST: &str = "hash::interop_tests::all_candidate_answers";

struct Batch {
    frames: Vec<u8>,
    answers: Vec<u8>,
}

fn decode(field: &str, size: usize, out: &mut Vec<u8>) -> Result<()> {
    // The caller bounds size before conversion. Reject signs and non-ASCII digits.
    if field.len() != size * 2
        || !field
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err("invalid lowercase hex field".into());
    }
    for pair in field.as_bytes().as_chunks::<2>().0 {
        out.push(u8::from_str_radix(std::str::from_utf8(pair)?, 16)?);
    }
    Ok(())
}

impl Batch {
    fn push(&mut self, line: &str) -> Result<()> {
        let mut fields = line.split(' ');
        let length = fields.next().ok_or("missing byte count")?;
        let message = fields.next().ok_or("missing message")?;
        let digest = fields.next().ok_or("missing answer")?;
        if fields.next().is_some() {
            return Err("extra field".into());
        }
        let n = length.parse::<usize>()?;
        if n > MAX_MESSAGE || length != n.to_string() {
            return Err("invalid byte count".into());
        }
        self.frames
            .extend_from_slice(&u32::try_from(n)?.to_be_bytes());
        if n == 0 {
            if message != "-" {
                return Err("expected empty message marker".into());
            }
        } else {
            decode(message, n, &mut self.frames)?;
        }
        decode(digest, WIDTH, &mut self.answers)
    }

    fn parse(text: &str) -> Result<Self> {
        let mut batch = Self {
            frames: Vec::with_capacity(STREAM_LEN),
            answers: Vec::with_capacity(MAX_OUTPUT),
        };
        let lines = text
            .strip_suffix('\n')
            .ok_or("missing final LF")?
            .split('\n');
        if lines.clone().count() != ROWS {
            return Err("expected 241 records".into());
        }
        for (i, line) in lines.enumerate() {
            batch
                .push(line)
                .map_err(|e| format!("record {}: {e}", i + 1))?;
        }
        if batch.frames.len() != STREAM_LEN {
            return Err("wrong total input length".into());
        }
        Ok(batch)
    }
}

fn compare(expected: &[u8], actual: &[u8]) -> Result<()> {
    if actual.len() != expected.len() {
        return Err(format!(
            "output length {}, expected {}",
            actual.len(),
            expected.len()
        )
        .into());
    }
    if let Some(i) = actual.iter().zip(expected).position(|(a, b)| a != b) {
        return Err(format!(
            "digest mismatch at record {}, byte {}",
            i / WIDTH + 1,
            i % WIDTH
        )
        .into());
    }
    Ok(())
}

fn build(stage: &str, cmd: &mut Command) -> Result<()> {
    crate::run(cmd).map_err(|e| format!("{stage}: {e}").into())
}

fn c_client(dir: &Path) -> Result<Command> {
    let object = dir.join("reference.o");
    let binary = dir.join("reference-c");
    let mut compile = Command::new("cc");
    let mut link = Command::new("cc");
    if let Some(root) = env::var_os("OPENSSL_DIR") {
        let root = Path::new(&root);
        compile.arg("-I").arg(root.join("include"));
        link.arg("-L").arg(root.join("lib"));
    }
    build(
        "C compilation",
        compile
            .args([
                "-std=c11",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-c",
                "tests/interoperability/c_reference.c",
                "-o",
            ])
            .arg(&object),
    )?;
    build(
        "C link",
        link.arg(object).args(["-lcrypto", "-o"]).arg(&binary),
    )?;
    Ok(Command::new(binary))
}

pub(super) fn go_binary(dir: &Path, source: &str) -> Result<std::path::PathBuf> {
    let binary = dir.join("reference-go");
    build(
        "Go build",
        Command::new("go")
            .env("GOTOOLCHAIN", "local")
            .env("GOWORK", "off")
            .env("GOPROXY", "off")
            .args(["build", "-trimpath", "-o"])
            .arg(&binary)
            .arg(source),
    )?;
    Ok(binary)
}

// The complete input is a bounded file. Reading stdout cannot block a parent
// writer, and we need only one byte past the expected output to flag excess.
fn invoke(cmd: &mut Command, path: &Path, input: &[u8], status: i32) -> Result<Vec<u8>> {
    fs::write(path, input)?;
    let mut child = cmd
        .stdin(File::open(path)?)
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|e| format!("launch {cmd:?}: {e}"))?;
    let mut bytes = Vec::with_capacity(MAX_OUTPUT + 1);
    let read = child
        .stdout
        .take()
        .ok_or("missing pipe")?
        .take(u64::try_from(MAX_OUTPUT + 1)?)
        .read_to_end(&mut bytes);
    if read.is_err() || bytes.len() > MAX_OUTPUT {
        // The child may have exited before the signal. Always reap it.
        let _ = child.kill();
    }
    let result = child.wait()?;
    read?;
    if bytes.len() > MAX_OUTPUT {
        return Err("excess output".into());
    }
    if result.code() != Some(status) {
        return Err(format!("execution {result}, expected exit {status}").into());
    }
    Ok(bytes)
}

fn external(name: &str, batch: &Batch) -> Result<()> {
    let scratch = Scratch::new()?;
    let path = scratch.path().join("input");
    let mut cmd = match name {
        "c" => c_client(scratch.path())?,
        "python" => {
            let mut cmd = Command::new("python3");
            cmd.args(["-I", "-B", "tests/interoperability/python_reference.py"]);
            cmd
        }
        "go" => Command::new(go_binary(
            scratch.path(),
            "tests/interoperability/go_reference.go",
        )?),
        _ => return Err("unknown client".into()),
    };
    compare(&batch.answers, &invoke(&mut cmd, &path, &batch.frames, 0)?)?;
    // Supply the entire oversized body so truncation cannot mask a missing bound.
    let mut oversized = 13_837_u32.to_be_bytes().to_vec();
    oversized.resize(4 + 13_837, 0);
    let empty = batch
        .answers
        .first_chunk::<WIDTH>()
        .ok_or("missing empty digest")?;
    let preceding = empty.repeat(ROWS);
    for (kind, bad, expected) in [
        ("short header", &[0, 0, 0][..], &[][..]),
        ("short body", &[0, 0, 0, 2, 1], &[]),
        ("oversized message", &oversized, &[]),
        ("extra record", &[0; (ROWS + 1) * 4], &preceding),
    ] {
        let output = invoke(&mut cmd, &path, bad, 2).map_err(|e| format!("{kind}: {e}"))?;
        compare(expected, &output).map_err(|e| format!("{kind}: {e}"))?;
    }
    Ok(())
}

fn matched_test(report: &str, name: &str) -> bool {
    report
        .lines()
        .any(|line| line == format!("test {name} ... ok"))
        && report
            .lines()
            .any(|line| line.starts_with("test result: ok. 1 passed; 0 failed; 0 ignored;"))
}

pub(super) fn exact_test(name: &str) -> Result<()> {
    build(
        "Rust test compilation",
        Command::new("cargo").args(["test", "--frozen", "--lib", "--no-run"]),
    )?;
    let output = Command::new("cargo")
        .args([
            "test", "--frozen", "--lib", name, "--", "--exact", "--color", "never",
        ])
        .stderr(Stdio::inherit())
        .output()?;
    let report = std::str::from_utf8(&output.stdout)?;
    if !output.status.success() {
        return Err(format!("Rust test execution {}\n{report}", output.status).into());
    }
    if !matched_test(report, name) {
        return Err(format!("missing successful Rust test: {name}").into());
    }
    Ok(())
}

pub(super) fn run(selected: Option<&str>) -> Result<()> {
    let clients = ["rust", "c", "python", "go"];
    if selected.is_some_and(|s| !clients.contains(&s)) {
        return Err("usage: cargo xtask interop [rust|c|python|go]".into());
    }
    policy::check_vectors(Path::new("."))?;
    let mut text = String::new();
    File::open(FILE)?
        .take(u64::try_from(FILE_LEN + 1)?)
        .read_to_string(&mut text)?;
    if text.len() != FILE_LEN {
        return Err("unexpected vector file length".into());
    }
    let batch = Batch::parse(&text)?;
    for name in clients
        .into_iter()
        .filter(|&name| selected.is_none_or(|s| s == name))
    {
        if name == "rust" {
            exact_test(RUST_TEST)?;
            println!("rust (internal)  {ROWS}/{ROWS} SHA3-256 answers");
        } else {
            external(name, &batch).map_err(|e| format!("{name}: {e}"))?;
            println!(
                "{name} (reference)  {ROWS}/{ROWS} SHA3-256 answers, 4/4 malformed streams rejected"
            );
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURE: &str = include_str!("../../tests/vectors/sha3-256-interop.txt");

    #[test]
    fn frozen_stream_layout() -> Result<()> {
        let batch = Batch::parse(FIXTURE)?;
        assert_eq!(batch.frames.len(), 716_413);
        assert_eq!(batch.answers.len(), 7_712);
        // An empty frame, then one byte e9. The next header starts at 9.
        assert_eq!(
            batch.frames.first_chunk::<9>(),
            Some(&[0, 0, 0, 0, 0, 0, 0, 1, 0xe9])
        );
        // Offsets in the input and answer streams are intentionally different.
        let start = 19 * 4 + 18 * 19 / 2;
        assert_eq!(batch.frames.get(start..start + 4), Some(&[0, 0, 0, 19][..]));
        assert_eq!(
            batch.frames.get(start + 4 + 14..start + 4 + 19),
            Some(&[0, 0x57, 0xa0, 0x8a, 0x6b][..])
        );
        assert_eq!(
            batch.answers.get(608..612),
            Some(&[0x7a, 0xac, 0xa8, 0x0d][..])
        );
        Ok(())
    }

    #[test]
    fn rejects_bad_records() {
        let digest = "ab".repeat(32);
        for row in [
            "0 00", "1 -", "01 ff", "1 FF", "1 abcd", "2 a9", "1 zz", "13837 00", "0  -",
        ] {
            let mut batch = Batch {
                frames: vec![],
                answers: vec![],
            };
            assert!(batch.push(&format!("{row} {digest}")).is_err());
        }
        for bad in [
            "0 - 00".to_owned(),
            format!("0 - {digest} 0"),
            format!("0 - {}", digest.to_ascii_uppercase()),
        ] {
            let mut batch = Batch {
                frames: vec![],
                answers: vec![],
            };
            assert!(batch.push(&bad).is_err());
        }
        assert!(Batch::parse(FIXTURE.trim_end()).is_err());
        assert!(Batch::parse(&format!("{FIXTURE}\n")).is_err());
        assert!(Batch::parse(&format!("0 - {digest}\n").repeat(241)).is_err());
    }

    #[test]
    fn detects_incomplete_or_different_answers() -> Result<()> {
        let expected = Batch::parse(FIXTURE)?.answers;
        compare(&expected, &expected)?;
        assert!(compare(&expected, &[]).is_err());
        let mut bad = expected.clone();
        bad.push(0);
        assert!(compare(&expected, &bad).is_err());
        bad.truncate(7_711);
        assert!(compare(&expected, &bad).is_err());
        let mut swapped = expected.clone();
        swapped.rotate_left(32);
        assert!(compare(&expected, &swapped).is_err());
        let mut changed = expected.clone();
        *changed.get_mut(608).ok_or("row 20")? ^= 1;
        let message = compare(&expected, &changed)
            .err()
            .ok_or("accepted wrong answer")?;
        assert_eq!(message.to_string(), "digest mismatch at record 20, byte 0");
        Ok(())
    }

    #[test]
    fn requires_one_matching_test() {
        let ok = format!(
            "test {RUST_TEST} ... ok\ntest result: ok. 1 passed; 0 failed; 0 ignored; 0 measured"
        );
        assert!(matched_test(&ok, RUST_TEST));
        assert!(!matched_test(&ok, "another_case"));
        for bad in [
            ok.replace(RUST_TEST, "other"),
            ok.replace("1 passed", "0 passed"),
            ok.replace("0 ignored", "1 ignored"),
            ok.replace("... ok", "... FAILED"),
        ] {
            assert!(!matched_test(&bad, RUST_TEST));
        }
    }
}
