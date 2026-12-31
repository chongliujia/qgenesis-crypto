//! I76. Each language writes a complete finite public transcript for all three readers.

use crate::{
    Result, capture, history_vectors::Corpus, interop, policy, scratch::Scratch,
    signature_interop::TransferVerifier, transfer_stream,
};
use std::{
    fs::{self, File},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    process::Command,
};

const FRAME: usize = 3427;
const LEN: usize = FRAME * 5;
const DIGEST: &str = "c43be94ddf2b3838b255a431ee9e5f2c3b62f805e0b95047fed409d45f5988d9";
const CHECKED: &[u8] = b"frames=5 bytes=17135\n";

enum Client {
    Python,
    Go(PathBuf),
}

fn check_exit(actual: Option<i32>, expected: i32, diagnostics: u64) -> Result<()> {
    if actual != Some(expected) || diagnostics != 0 {
        return Err(format!(
            "expected exit {expected}, got {actual:?} and {diagnostics} diagnostic bytes"
        )
        .into());
    }
    Ok(())
}

impl Client {
    fn invoke(
        &self,
        dir: &Path,
        mode: &str,
        input: &[u8],
        code: i32,
        size: usize,
    ) -> Result<Vec<u8>> {
        let mut cmd = match self {
            Self::Python => {
                let mut python = Command::new("python3");
                python.args(["-I", "-B", "tests/interoperability/transfer_reference.py"]);
                python
            }
            Self::Go(path) => Command::new(path),
        };
        let source = dir.join("input");
        let stdout = dir.join("reference.out");
        let stderr = dir.join("reference.err");
        fs::write(&source, input)?;
        let status = cmd
            .arg(mode)
            .stdin(File::open(source)?)
            .stdout(File::create(&stdout)?)
            .stderr(File::create(&stderr)?)
            .status()
            .map_err(|e| format!("failed to start {cmd:?}: {e}"))?;
        check_exit(status.code(), code, fs::metadata(stderr)?.len())?;
        let mut output = Vec::with_capacity(size + 1);
        File::open(stdout)?
            .take(u64::try_from(size + 1)?)
            .read_to_end(&mut output)?;
        if output.len() != size {
            return Err(format!("expected {size} bytes from {cmd:?}, got {}", output.len()).into());
        }
        Ok(output)
    }

    fn check(&self, dir: &Path, bytes: &[u8]) -> Result<()> {
        let report = self.invoke(dir, "check", bytes, 0, CHECKED.len())?;
        if report != CHECKED {
            return Err("unexpected transfer reference report".into());
        }
        Ok(())
    }
}

pub(super) fn malformed(bytes: &[u8]) -> Result<[(&'static str, Vec<u8>); 8]> {
    let stream: &[u8; LEN] = bytes.try_into()?;
    let mut oversized = *stream;
    oversized[..4].fill(0xff);
    let mut reordered = *stream;
    reordered[..2 * FRAME].rotate_left(FRAME);
    let mut amount = *stream;
    amount[4 + 98] ^= 1;
    let mut signature = *stream;
    // Target a retry to exercise checks on a previously seen message.
    signature[2 * FRAME + 4 + 114] ^= 1;
    let mut extra = bytes.to_vec();
    extra.push(0);
    Ok([
        ("short header", stream[..3].to_vec()),
        ("short payload", stream[..LEN - 1].to_vec()),
        ("excess length", oversized.to_vec()),
        ("reordered", reordered.to_vec()),
        ("amount", amount.to_vec()),
        ("retry signature", signature.to_vec()),
        ("missing last frame", stream[..LEN - FRAME].to_vec()),
        ("trailing byte", extra),
    ])
}

// The native test checks total length before decoding any frames. Keep its
// expected failure independent of the streaming OpenSSL path below.
pub(super) fn native_rejection(kind: &str) -> Result<&'static str> {
    match kind {
        "short header" | "short payload" | "missing last frame" | "trailing byte" => Ok("length"),
        "excess length" => Ok("frame"),
        "reordered" => Ok("account"),
        "amount" | "retry signature" => Ok("signature"),
        _ => Err(format!("unknown transfer case: {kind}").into()),
    }
}

fn rejected(
    corpus: &Corpus,
    verifier: &TransferVerifier<'_>,
    kind: &str,
    bad: &[u8],
) -> Result<()> {
    let mut failure = None;
    let mut report = Vec::new();
    let mut calls = 0;
    let result = transfer_stream::receive(corpus, bad, &mut report, |body, sig| {
        calls += 1;
        verifier.verify(body, sig).inspect_err(|err| {
            failure = Some(err.is::<crate::signature_interop::InvalidTransferSignature>());
        })
    });
    let error = result.err().ok_or("Rust accepted an invalid stream")?;
    let is_io = |wanted| {
        error
            .downcast_ref::<io::Error>()
            .is_some_and(|e| e.kind() == wanted)
    };
    let right_reason = match (kind, failure) {
        ("amount", Some(true)) => calls == 1,
        ("retry signature", Some(true)) => calls == 3,
        ("short header" | "short payload", None) => is_io(io::ErrorKind::UnexpectedEof),
        ("excess length", None) => is_io(io::ErrorKind::InvalidData),
        ("reordered", None) => error.to_string() == "frame 0 refused: Gap",
        ("missing last frame", None) => error.to_string() == "missing signed frame 4",
        ("trailing byte", None) => error.to_string() == "trailing data after signed transfers",
        _ => false,
    };
    if !right_reason || !report.is_empty() {
        return Err(format!("unexpected Rust result for {kind}: {error}").into());
    }
    Ok(())
}

pub(super) fn run() -> Result<()> {
    policy::check_vectors(Path::new("."))?;
    interop::exact_test("tests::transfer_history_cases::five_frames_keep_old_receipts")?;
    let native = crate::offline::Runner::new()?;
    let corpus = Corpus::load()?;
    let temp = Scratch::new()?;
    let dir = temp.path();
    let verifier = TransferVerifier::open(dir, &corpus.der)?;
    let clients = [
        ("python", Client::Python),
        (
            "go",
            Client::Go(interop::go_binary(
                dir,
                "tests/interoperability/transfer_reference.go",
            )?),
        ),
    ];
    let mut rust = Vec::with_capacity(LEN);
    transfer_stream::send(&corpus, &mut rust)?;
    let original = dir.join("stream.bin");
    fs::write(&original, &rust)?;
    let hash = capture(policy::sha256_command().stdin(File::open(original)?))?;
    if hash.split_ascii_whitespace().next() != Some(DIGEST) {
        return Err("signed stream SHA-256 mismatch".into());
    }

    let cross_check = |name: &str, stream: &[u8]| -> Result<()> {
        if stream != rust {
            return Err(format!("{name} disagrees with the frozen stream").into());
        }
        native
            .transfer(stream, "ok")
            .map_err(|e| format!("{name} to native Rust: {e}"))?;
        let mut report = Vec::new();
        transfer_stream::receive(&corpus, stream, &mut report, |body, sig| {
            verifier.verify(body, sig)
        })?;
        if report != transfer_stream::REPORT {
            return Err("missing Rust receipt summary".into());
        }
        for (reader, client) in &clients {
            client
                .check(dir, stream)
                .map_err(|e| format!("{name} to {reader}: {e}"))?;
        }
        writeln!(
            io::stdout().lock(),
            "{name}: {LEN} bytes accepted by Rust, Python and Go"
        )?;
        Ok(())
    };
    cross_check("rust", &rust)?;
    for (name, client) in &clients {
        cross_check(name, &client.invoke(dir, "emit", &[], 0, LEN)?)?;
    }
    for (kind, bad) in malformed(&rust)? {
        rejected(&corpus, &verifier, kind, &bad)?;
        native
            .transfer(&bad, native_rejection(kind)?)
            .map_err(|e| format!("native Rust mishandled {kind}: {e}"))?;
        for (name, client) in &clients {
            client
                .invoke(dir, "check", &bad, 2, 0)
                .map_err(|e| format!("{name} accepted or mishandled {kind}: {e}"))?;
        }
    }
    native.finish()?;
    writeln!(
        io::stdout().lock(),
        "9/9 writer-reader pairs matched, Rust, Python and Go rejected 8/8 malformed streams each"
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_rejection_stages() -> Result<()> {
        let mut bytes = Vec::new();
        transfer_stream::send(&Corpus::load()?, &mut bytes)?;
        let mut actual = Vec::new();
        for (kind, input) in malformed(&bytes)? {
            actual.push((kind, input.len(), native_rejection(kind)?));
        }
        assert_eq!(
            actual,
            [
                ("short header", 3, "length"),
                ("short payload", 17_134, "length"),
                ("excess length", 17_135, "frame"),
                ("reordered", 17_135, "account"),
                ("amount", 17_135, "signature"),
                ("retry signature", 17_135, "signature"),
                ("missing last frame", 13_708, "length"),
                ("trailing byte", 17_136, "length"),
            ]
        );
        for unknown in ["", "ok", "short", "retry signatures"] {
            assert!(native_rejection(unknown).is_err());
        }
        Ok(())
    }

    #[test]
    fn exit_status_is_not_a_rejection() -> Result<()> {
        check_exit(Some(2), 2, 0)?;
        check_exit(Some(0), 0, 0)?;
        for code in [Some(0), Some(1), Some(3), None] {
            assert!(check_exit(code, 2, 0).is_err());
        }
        assert!(check_exit(Some(2), 2, 1).is_err());
        assert!(check_exit(Some(2), 0, 0).is_err());
        Ok(())
    }

    #[test]
    fn invalid_streams_have_no_receipts() -> Result<()> {
        let mut bytes = Vec::new();
        let corpus = Corpus::load()?;
        transfer_stream::send(&corpus, &mut bytes)?;
        assert!(malformed(&[]).is_err());
        for (kind, bad) in malformed(&bytes)? {
            let mut report = Vec::new();
            let mut calls = 0;
            let result = transfer_stream::receive(&corpus, bad.as_slice(), &mut report, |_, _| {
                calls += 1;
                Ok(())
            });
            assert!(result.is_err(), "{kind}");
            assert!(report.is_empty(), "{kind}");
            assert_eq!(
                calls,
                match kind {
                    "short header" | "excess length" => 0,
                    "amount" | "reordered" => 1,
                    "retry signature" => 3,
                    "trailing byte" => 5,
                    _ => 4,
                }
            );
        }
        Ok(())
    }
}
