//! Replay fixed public files independently of the streaming byte generator.
#[path = "document_pipe.rs"]
pub(crate) mod pipe;
#[path = "document_roundtrip.rs"]
pub(crate) mod roundtrip;

use super::{Expect, OpenSsl, Sample};
use crate::{
    Result,
    interop::exact_test,
    openssl::{hex, read_fixture},
    policy,
    scratch::Scratch,
};
use std::{
    fs,
    io::{self, Write},
    path::Path,
    process::Command,
};

const FILE: &str = "tests/vectors/document-signatures.txt";
const SIZE: usize = 85_459;
const PURPOSE: &str = "context-string:QGX/FILE/v1";
const OTHER: &str = "context-string:QGX/FILE/v2";
pub(crate) const LONG: &str = "d9542bce32262862324917319f770b27586806d3a7260cfd2a351576182070c6";
const EMPTY: &str = "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a";
const ROWS: [(&str, &str, usize, usize); 5] = [
    ("ML-DSA-65", "message", 1974, 3309),
    ("SLH-DSA-SHA2-128s", "message", 50, 7856),
    ("SLH-DSA-SHA2-192s", "message", 66, 16224),
    ("SLH-DSA-SHAKE-128s", "message", 50, 7856),
    ("ML-DSA-65", "empty", 1974, 3309),
];

struct Record {
    set: &'static str,
    body: &'static str,
    sample: Sample,
}

fn parse(text: &str) -> Result<Vec<Record>> {
    if text.len() != SIZE || !text.ends_with('\n') {
        return Err("unexpected document fixture size or terminator".into());
    }
    let mut lines = text.split_terminator('\n');
    let mut records = Vec::with_capacity(ROWS.len());
    for (set, body, key_len, sig_len) in ROWS {
        let mut row = lines.next().ok_or("missing document row")?.split(' ');
        if row.next() != Some(set) || row.next() != Some(body) {
            return Err(format!("expected {set} {body}").into());
        }
        let der = hex(row.next().ok_or("missing SPKI")?, key_len)?;
        let signature = hex(row.next().ok_or("missing signature")?, sig_len)?;
        if row.next().is_some() {
            return Err("extra document field".into());
        }
        records.push(Record {
            set,
            body,
            sample: Sample { der, signature },
        });
    }
    if lines.next().is_some() {
        return Err("extra document row".into());
    }
    Ok(records)
}

fn message_bytes() -> impl Iterator<Item = u8> {
    (0..=262_144_u32)
        .flat_map(u32::to_le_bytes)
        .chain([0, 0xe2, 0xff])
}

pub(crate) fn message() -> Vec<u8> {
    let mut bytes = Vec::with_capacity(1_048_583);
    bytes.extend(message_bytes());
    bytes
}

fn documents(tool: &OpenSsl<'_>) -> Result<()> {
    let mut bytes = message();
    fs::write(tool.dir.join("message"), &bytes)?;
    *bytes.last_mut().ok_or("empty long document")? ^= 1;
    fs::write(tool.dir.join("changed"), &bytes)?;
    fs::write(tool.dir.join("empty"), [])?;
    fs::write(tool.dir.join("added"), [0])?;
    for (name, expected) in [("message", LONG), ("empty", EMPTY)] {
        let digest: [u8; 32] = hex(expected, 32)?.try_into().map_err(|_| "digest width")?;
        tool.invoke(
            Command::new(&tool.binary)
                .args(["dgst", "-sha3-256", "-binary"])
                .arg(tool.dir.join(name)),
            Expect::Digest(&digest),
        )?;
    }
    Ok(())
}

fn replay(tool: &OpenSsl<'_>, record: &Record) -> Result<()> {
    let key = tool.dir.join("pk.der");
    fs::write(&key, &record.sample.der)?;
    fs::write(tool.dir.join("sig.bin"), &record.sample.signature)?;
    tool.invoke(
        Command::new(&tool.binary)
            .args(["pkey", "-pubin", "-inform", "DER", "-in"])
            .arg(&key)
            .args(["-pubout", "-outform", "DER"]),
        Expect::Der(&record.sample.der),
    )?;
    tool.verify(&key, record.body, PURPOSE, Expect::Valid)
        .map_err(|e| format!("original: {e}"))?;
    let wrong = if record.body == "message" {
        "changed"
    } else {
        "added"
    };
    tool.verify(&key, wrong, PURPOSE, Expect::Invalid(record.set))
        .map_err(|e| format!("changed body: {e}"))?;
    tool.verify(&key, record.body, OTHER, Expect::Invalid(record.set))
        .map_err(|e| format!("changed context: {e}"))?;
    Ok(())
}

/// Check actual in-crate delivery, including process exit, without OpenSSL.
pub(crate) fn recover() -> Result<()> {
    policy::check_vectors(Path::new("."))?;
    for test in [
        "tests::file_receiver::exact_two_pass_budget",
        "tests::file_receiver::failed_pass_is_never_confirmed",
        "tests::document_store::restart_and_contending_writers",
        "tests::document_store::damaged_or_withdrawn_files",
        "tests::verifier_restart::refresh_after_readback",
    ] {
        exact_test(test)?;
    }
    writeln!(
        io::stdout().lock(),
        "Document readback, recovery, and authorization checks passed, including verifier restart"
    )?;
    Ok(())
}

pub(crate) fn run() -> Result<()> {
    policy::check_vectors(Path::new("."))?;
    let records = parse(&read_fixture(FILE, SIZE)?)?;
    exact_test("verification::document::tests::independent_long_documents")?;
    exact_test("verification::document::tests::empty_and_irrecoverable_lengths")?;
    let dir = Scratch::new()?;
    let (tool, version) = OpenSsl::open(dir.path())?;
    documents(&tool)?;
    for record in &records {
        replay(&tool, record)
            .map_err(|e| format!("OpenSSL {version} {} {}: {e}", record.set, record.body))?;
    }
    writeln!(
        io::stdout().lock(),
        "OpenSSL {version}: 2 file digests checked, {} signatures verified, {} altered inputs rejected",
        records.len(),
        records.len() * 2
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    const FIXTURE: &str = include_str!("../../tests/vectors/document-signatures.txt");

    #[test]
    fn strict_document_corpus() -> Result<()> {
        assert_eq!(parse(FIXTURE)?.len(), 5);
        for changed in [
            FIXTURE.trim_end().to_owned(),
            format!("{FIXTURE}\n"),
            format!("{} ", FIXTURE.trim_end()),
            FIXTURE.replacen("ML-DSA-65", "ML-DSA-87", 1),
            FIXTURE.replacen("message", "unknown", 1),
            FIXTURE.replacen(" 3082", " 3Z82", 1),
            FIXTURE.replacen(" 3082", " 3A82", 1),
            FIXTURE.replacen(" 3082", " 30 2", 1),
            FIXTURE.replacen("message ", "message\t", 1),
        ] {
            assert_ne!(changed, FIXTURE);
            assert!(parse(&changed).is_err());
        }
        Ok(())
    }

    #[test]
    fn binary_documents() {
        let bytes = message();
        assert_eq!(bytes.len(), 1_048_583);
        assert!(bytes.starts_with(&[0, 0, 0, 0, 1, 0, 0, 0]));
        assert!(bytes.ends_with(&[0xff, 0xff, 3, 0, 0, 0, 4, 0, 0, 0xe2, 0xff]));
    }
}
