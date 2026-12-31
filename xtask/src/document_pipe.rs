//! P84. Exactly one public file. Both the key and detached signature are local.

use super::{Expect, FILE, LONG, OpenSsl, PURPOSE, SIZE, message_bytes, parse};
use crate::{
    Result, decode_hex,
    document_io::{Budget, pump},
    openssl::read_fixture,
    policy,
    scratch::Scratch,
    signature_interop::InvalidTransferSignature,
};
use std::{
    fs::{self, File},
    io::{self, IsTerminal, Read, Write},
    path::Path,
    process::Command,
};

const LENGTH: u64 = 1_048_583;
const PIN: &str = "76fb468d2aa578a7f502a3adc0a703526416df681d82d5badf7472246a604552";
const BODY: &str = "document.bin";

// The generator is consumed directly, without building a 1 MiB message first.
struct Source<I>(I);

impl<I: Iterator<Item = u8>> Read for Source<I> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let mut count = 0;
        for (dest, byte) in buffer.iter_mut().zip(&mut self.0) {
            *dest = byte;
            count += 1;
        }
        Ok(count)
    }
}

fn copy(mut source: impl Read, mut dest: impl Write) -> Result<()> {
    // Even one-byte reads and writes leave room for EOF, flush and interrupts.
    let mut budget = Budget::new(2 * LENGTH + 4096);
    pump(&mut source, &mut dest, LENGTH, &mut budget, |_| {
        Ok::<(), ()>(())
    })
    .map_err(|e| format!("document stream: {e}").into())
}

#[derive(Debug, PartialEq, Eq)]
enum Check {
    Pin,
    Signature,
    Digest,
}

fn receive(
    dir: &Path,
    input: impl Read,
    mut output: impl Write,
    mut verify: impl FnMut(Check) -> Result<()>,
) -> Result<()> {
    verify(Check::Pin)?;
    {
        let mut file = File::create_new(dir.join(BODY))?;
        copy(input, &mut file)?;
        file.sync_all()?;
    }
    // The private directory stays under this tool's exclusive control.
    // OpenSSL reopens the same closed file for both independent checks.
    verify(Check::Signature)?;
    verify(Check::Digest)?;
    writeln!(output, "bytes={LENGTH} sha3-256={LONG}")?;
    output.flush()?;
    Ok(())
}

fn check_digest(tool: &OpenSsl<'_>, path: &Path, expected: &str) -> Result<()> {
    tool.invoke(
        Command::new(&tool.binary)
            .args(["dgst", "-sha3-256", "-binary"])
            .arg(path),
        Expect::Digest(&decode_hex(expected)?),
    )?;
    Ok(())
}

fn signature_result(result: Result<()>) -> Result<()> {
    // P84 uses exactly the pure ML-DSA-65 result diagnostics checked for H74.
    result.map_err(|err| {
        if err.is::<InvalidTransferSignature>() {
            "invalid ML-DSA-65 document signature".into()
        } else {
            format!("OpenSSL document verification failed: {err}").into()
        }
    })
}

fn check_input() -> Result<()> {
    let records = parse(&read_fixture(FILE, SIZE)?)?;
    let record = records.first().ok_or("missing ML-DSA-65 document")?;
    let dir = Scratch::new()?;
    let (tool, _) = OpenSsl::open(dir.path())?;
    let key = dir.path().join("pk.der");
    fs::write(&key, &record.sample.der)?;
    fs::write(dir.path().join("sig.bin"), &record.sample.signature)?;
    receive(
        dir.path(),
        io::stdin().lock(),
        io::stdout().lock(),
        |check| match check {
            Check::Pin => {
                check_digest(&tool, &key, PIN).map_err(|e| format!("document key pin: {e}").into())
            }
            Check::Signature => {
                signature_result(tool.verify(&key, BODY, PURPOSE, Expect::Transfer))
            }
            Check::Digest => check_digest(&tool, &dir.path().join(BODY), LONG)
                .map_err(|e| format!("document digest: {e}").into()),
        },
    )
}

pub(crate) fn run(action: &str) -> Result<()> {
    policy::check_vectors(Path::new("."))?;
    match action {
        "send" if io::stdout().is_terminal() => {
            Err("redirect binary stdout to a file or pipe".into())
        }
        "send" => copy(Source(message_bytes()), io::stdout().lock()),
        "receive" if io::stdin().is_terminal() => {
            Err("supply a finite public file on stdin".into())
        }
        "receive" => check_input(),
        _ => Err("unknown document operation".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Check::{Digest, Pin, Signature};
    use std::io::Cursor;

    #[test]
    fn finite_stream_report() -> Result<()> {
        let mut sent = Vec::new();
        copy(Source(message_bytes()), &mut sent)?;
        assert_eq!(sent.len(), 1_048_583);
        let (words, tail) = sent.as_chunks::<4>();
        assert_eq!(tail, &[0, 0xe2, 0xff]);
        for (expected, &word) in words.iter().enumerate() {
            assert_eq!(u32::from_le_bytes(word), u32::try_from(expected)?);
        }
        let dir = Scratch::new()?;
        let mut output = Vec::new();
        let mut steps = Vec::new();
        let file = dir.path().join("document.bin");
        receive(dir.path(), sent.as_slice(), &mut output, |step| {
            if step == Pin {
                assert!(!file.try_exists()?);
            } else {
                assert_eq!(fs::read(&file)?, sent);
            }
            steps.push(step);
            Ok(())
        })?;
        assert_eq!(steps, [Pin, Signature, Digest]);
        assert_eq!(output, b"bytes=1048583 sha3-256=d9542bce32262862324917319f770b27586806d3a7260cfd2a351576182070c6\n");
        Ok(())
    }

    #[test]
    fn strict_input_boundaries() -> Result<()> {
        let mut data = super::super::message();
        data.extend_from_slice(&[0, 1, 2]);
        for len in [0, 1, 4092, 4093, 1_048_582, 1_048_584, 1_048_586] {
            let mut input = Cursor::new(data.get(..len).ok_or("length")?);
            let mut output = Vec::new();
            let dir = Scratch::new()?;
            let mut steps = Vec::new();
            let result = receive(dir.path(), &mut input, &mut output, |step| {
                steps.push(step);
                Ok(())
            });
            assert!(result.is_err());
            assert_eq!(steps, [Pin]);
            assert_eq!(input.position(), u64::try_from(len.min(1_048_584))?);
            assert!(output.is_empty());
        }
        let dir = Scratch::new()?;
        let file = dir.path().join("document.bin");
        fs::write(&file, b"previous")?;
        let mut output = Vec::new();
        assert!(receive(dir.path(), Source(message_bytes()), &mut output, |_| Ok(())).is_err());
        assert!(output.is_empty());
        assert_eq!(fs::read(&file)?, b"previous");
        Ok(())
    }

    #[test]
    fn verification_precedes_report() -> Result<()> {
        let mut bytes = super::super::message();
        for (failure, expected) in [(Pin, 1), (Signature, 2), (Digest, 3)] {
            let dir = Scratch::new()?;
            let mut output = Vec::new();
            let mut checks = 0;
            let mut input = Cursor::new(&bytes);
            let result = receive(dir.path(), &mut input, &mut output, |step| {
                checks += 1;
                if step == failure {
                    return Err("stopped".into());
                }
                Ok(())
            });
            assert!(result.is_err());
            assert_eq!(checks, expected);
            assert_eq!(input.position(), if failure == Pin { 0 } else { 1_048_583 });
            assert!(output.is_empty());
        }
        *bytes.last_mut().ok_or("sample")? = 0xfe;
        let dir = Scratch::new()?;
        let mut output = Vec::new();
        let failure = receive(dir.path(), bytes.as_slice(), &mut output, |step| {
            if step == Pin {
                return Ok(());
            }
            assert_eq!(step, Signature);
            let saved = fs::read(dir.path().join(BODY))?;
            assert_eq!(saved.last(), Some(&0xfe));
            Err("wrong final byte".into())
        });
        assert!(failure.is_err());
        assert!(output.is_empty());
        Ok(())
    }

    #[test]
    fn tool_errors_are_distinct() -> Result<()> {
        let invalid = |status, stderr: &[u8]| {
            signature_result(Expect::Transfer.check(
                status,
                b"Signature Verification Failure\n",
                stderr,
            ))
            .err()
            .map(|e| e.to_string())
        };
        signature_result(Expect::Transfer.check(
            Some(0),
            b"Signature Verified Successfully\n",
            b"",
        ))?;
        assert_eq!(
            invalid(Some(1), b"").as_deref(),
            Some("invalid ML-DSA-65 document signature")
        );
        for error in [
            invalid(Some(1), b"provider unavailable\n"),
            invalid(Some(2), b""),
            invalid(None, b""),
        ] {
            assert!(error.is_some_and(|e| e.starts_with("OpenSSL document verification failed")));
        }
        let pin = decode_hex::<32>(PIN)?;
        let digest = decode_hex::<32>(LONG)?;
        assert!(Expect::Digest(&pin).check(Some(0), &digest, b"").is_err());
        assert!(Expect::Digest(&digest).check(Some(0), &pin, b"").is_err());
        Ok(())
    }
}
