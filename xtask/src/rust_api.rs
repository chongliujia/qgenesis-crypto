//! Chapter 065. Check the real release artifact without exposing a new API.

use crate::{Result, capture, diagnostics, interop, policy, scratch::Scratch};
use std::{fs, path::Path, process::Command};

const CONSUMER: &str = "tests/interoperability/rust_consumer.rs";
const PRIVATE: [&str; 7] = [
    "math",
    "bitops",
    "hash",
    "poly",
    "requests",
    "slh",
    "verification",
];

fn root() -> &'static Path {
    Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/.."))
}

fn client(library: &Path, source: &Path, out: &Path) -> Command {
    let mut cmd = Command::new("rustc");
    let mut link = std::ffi::OsString::from("qgenesis_crypto=");
    link.push(library);
    cmd.current_dir(root())
        .args(["--edition=2024", "--error-format=json", "--extern"])
        .arg(link)
        .arg(source)
        .arg("-o")
        .arg(out);
    cmd
}

// A private item elsewhere in the test suite must not satisfy the import check.
fn denied(status: Option<i32>, stderr: &[u8], file: &Path, module: &str) -> Result<()> {
    let error = diagnostics::check(status, stderr, Some("E0603"))?.ok_or("missing E0603")?;
    let spans = error
        .get("spans")
        .and_then(|s| s.as_array())
        .ok_or("missing spans")?;
    let mut primary = spans.iter().filter(|s| s["is_primary"] == true);
    let span = primary.next().ok_or("missing primary span")?;
    let prefix = "use qgenesis_crypto::";
    if primary.next().is_some()
        || span["file_name"].as_str() != Some(file.to_str().ok_or("non-UTF-8 probe path")?)
        || span["column_start"] != prefix.len() + 1
        || span["column_end"] != prefix.len() + module.len() + 1
        || span.pointer("/text/0/text").and_then(|v| v.as_str())
            != Some(&format!("{prefix}{module};"))
    {
        return Err(format!(
            "expected a private import of {module} in {}",
            file.display()
        )
        .into());
    }
    Ok(())
}

fn boundary() -> Result<()> {
    let scratch = Scratch::new()?;
    let dir = scratch.path();
    let host = capture(Command::new("rustc").args(["--print", "host-tuple"]))?;
    let host = host.trim();
    crate::run(
        Command::new("cargo")
            .current_dir(root())
            .args([
                "build",
                "--frozen",
                "--release",
                "--lib",
                "--target",
                host,
                "--target-dir",
            ])
            .arg(dir)
            .env("CARGO_BUILD_BUILD_DIR", dir.join("build")),
    )?;
    let lib = dir.join(host).join("release/libqgenesis_crypto.rlib");
    let source = dir.join("probe.rs");
    let control = dir.join("control");
    fs::write(&source, "extern crate qgenesis_crypto;\nfn main() {}\n")?;
    crate::run(&mut client(&lib, &source, &control))?;
    crate::run(&mut Command::new(control))?;

    let out = dir.join("probe");
    for module in PRIVATE {
        fs::write(
            &source,
            format!("use qgenesis_crypto::{module};\nfn main() {{}}\n"),
        )?;
        let output = client(&lib, &source, &out)
            .arg("--emit=metadata")
            .output()?;
        denied(output.status.code(), &output.stderr, &source, module)?;
    }
    let file = Path::new(CONSUMER);
    let output = client(&lib, file, &out).arg("--test").output()?;
    denied(output.status.code(), &output.stderr, file, "sha3")
}

pub(super) fn run() -> Result<()> {
    policy::check_vectors(root())?;
    boundary()?;
    println!("External Rust control linked and ran. All 8 private imports rejected (E0603).");
    for name in [
        "typed_call_example",
        "all_candidate_answers",
        "rejects_invalid_records",
        "repeated_and_concurrent_calls",
        "borrowed_subslices",
    ] {
        interop::exact_test(&format!("hash::interop_tests::{name}"))?;
    }
    println!("Internal SHA3-256: 241/241 answers, 8 offsets each. External API calls: 0.");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn private_release_imports() -> Result<()> {
        boundary()
    }

    #[test]
    fn requires_target_diagnostic() {
        let error = json!({"level":"error","code":{"code":"E0603"},"spans":[{
            "is_primary":true, "file_name":CONSUMER, "column_start":22,"column_end":26,
            "text":[{"text":"use qgenesis_crypto::sha3;"}]
        }]});
        let check =
            |status, text: &str| denied(status, text.as_bytes(), Path::new(CONSUMER), "sha3");
        let line = error.to_string();
        assert!(check(Some(1), &line).is_ok());
        assert!(check(Some(0), "").is_err());
        assert!(check(None, &line).is_err());
        for bad in [
            line.replace("E0603", "E0463"),
            line.replace("E0603", "E0432"),
            line.replace("sha3", "math"),
            line.replace(CONSUMER, "other.rs"),
            line.replace("true", "false"),
            line.replace("22", "23"),
            format!("{line}\n{line}"),
        ] {
            assert!(check(Some(1), &bad).is_err());
        }
    }

    fn rejected_zero(report: &str, name: &str) -> bool {
        let failed = format!("test contract::{name} ... FAILED");
        let header = format!("---- contract::{name} stdout ----");
        let Some((_, tail)) = report.split_once(&header) else {
            return false;
        };
        // Only accept this test's digest comparison, never a setup panic,
        // an input decoding error or a different test's failed assertion.
        let section = tail.split("\n---- ").next().unwrap_or_default();
        report.lines().any(|line| line == failed)
            && section.contains("assertion `left == right` failed")
            && section.contains(&format!("\n  left: {:?}\n right: [", [0_u8; 32]))
    }

    #[test]
    fn unrelated_consumer_failure_is_rejected() {
        let report = format!(
            "test contract::a ... FAILED\n---- contract::a stdout ----\ninvalid hex\n\
             ---- contract::b stdout ----\nassertion `left == right` failed\n  left: {:?}\n right: [1]",
            [0_u8; 32]
        );
        assert!(!rejected_zero(&report, "a"));
        assert!(!rejected_zero(&report, "b"));
    }

    #[test]
    fn consumer_detects_wrong_digest() -> Result<()> {
        // A deliberately wrong provider is confined to this negative test.
        let scratch = Scratch::new()?;
        let dir = scratch.path();
        let source = dir.join("wrong.rs");
        let library = dir.join("libwrong.rlib");
        fs::write(
            &source,
            "pub mod sha3 { pub fn sha3_256(_: &[u8]) -> [u8; 32] { [0; 32] } }",
        )?;
        crate::run(
            Command::new("rustc")
                .args(["--edition=2024", "--crate-type=rlib"])
                .arg(source)
                .arg("-o")
                .arg(&library),
        )?;
        let binary = dir.join("consumer");
        crate::run(client(&library, Path::new(CONSUMER), &binary).arg("--test"))?;
        let result = Command::new(binary)
            .args(["--color", "never", "--test-threads=1"])
            .output()?;
        let report = std::str::from_utf8(&result.stdout)?;
        assert_eq!(result.status.code(), Some(101), "{report}");
        for name in [
            "typed_call_example",
            "all_candidate_answers",
            "borrowed_subslices",
            "repeated_and_concurrent_calls",
        ] {
            assert!(rejected_zero(report, name), "{report}");
        }
        assert!(
            report.contains("test contract::rejects_invalid_records ... ok"),
            "{report}"
        );
        Ok(())
    }
}
