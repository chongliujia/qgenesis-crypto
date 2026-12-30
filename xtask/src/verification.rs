//! Compile private consumers in the real crate root, without exposing the API.

use crate::{Result, scratch::Scratch};
use serde_json::Value;
use std::{
    fs,
    io::Write,
    path::Path,
    process::{Command, Stdio},
};

fn diagnostics(status: Option<i32>, stderr: &[u8], expected: Option<&str>) -> Result<()> {
    let mut codes = Vec::new();
    for line in std::str::from_utf8(stderr)?.lines() {
        let entry: Value = serde_json::from_str(line)?;
        match entry.get("level").and_then(Value::as_str) {
            Some("error") => {
                if let Some(code) = entry.pointer("/code/code").and_then(Value::as_str) {
                    codes.push(code.to_owned());
                } else if !entry
                    .get("message")
                    .and_then(Value::as_str)
                    .is_some_and(|s| s.starts_with("aborting due to "))
                {
                    return Err(format!("unexpected compiler error: {line}").into());
                }
            }
            Some("warning" | "note" | "help" | "failure-note") => {}
            _ => return Err(format!("unexpected compiler diagnostic: {line}").into()),
        }
    }
    if status != Some(i32::from(expected.is_some())) || codes != expected.as_slice() {
        return Err(format!(
            "expected {expected:?}, got rustc status {status:?} and {codes:?}\n{}",
            String::from_utf8_lossy(stderr)
        )
        .into());
    }
    Ok(())
}

fn compile(probe: &str, expected: Option<&str>) -> Result<()> {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("../src");
    let dir = Scratch::new()?;
    let root = fs::read_to_string(src.join("lib.rs"))?;
    // stdin uses the working directory for mod declarations. Compile the
    // unmodified library plus a sibling function with normal crate visibility.
    let mut child = Command::new("rustc")
        .current_dir(src)
        .args([
            "--crate-name",
            "key_probe",
            "--edition=2024",
            "--crate-type=lib",
            "--emit=metadata",
            "--error-format=json",
            "--out-dir",
        ])
        .arg(dir.path())
        .arg("-")
        .stdin(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let mut input = child.stdin.take().ok_or("missing rustc stdin")?;
    let written = writeln!(input, "{root}\n{probe}");
    drop(input);
    let output = child.wait_with_output()?;
    written?;
    diagnostics(output.status.code(), &output.stderr, expected)
}

#[test]
fn verified_borrow_is_exclusive() -> Result<()> {
    let check = |actions: &str, expected| {
        let probe = format!(
            r#"
            fn consume(slot: &mut verification::KeySlot<'_>, body: &mut [u8; 114], sig: &[u8])
                -> Result<usize, verification::Error>
            {{
                let verified = slot.verify(12, b"QGX/TX/v1", body, sig)?;
                {actions}
                Ok(length)
            }}
        "#
        );
        compile(&probe, expected)
    };
    let read = "let length = verified.message().len();";
    let revoke = "slot.change(4, verification::Action::Revoke)?;";
    let write = "body[0] = 0;";
    check(&format!("{read} {revoke} {write}"), None)?;
    check(&format!("{revoke} {read}"), Some("E0499"))?;
    check(&format!("{write} {read}"), Some("E0506"))
}

#[test]
fn slot_cannot_be_duplicated() -> Result<()> {
    for bound in ["Copy", "Clone"] {
        let probe = format!(
            "fn duplicate() {{
            fn require<T: {bound}>() {{}}
            require::<verification::KeySlot<'static>>();
        }}"
        );
        compile(&probe, Some("E0277"))?;
    }
    Ok(())
}

#[test]
fn unrelated_failures_do_not_count() {
    let error = br#"{"level":"error","code":{"code":"E0499"}}"#;
    assert!(diagnostics(Some(1), error, Some("E0499")).is_ok());
    assert!(diagnostics(Some(1), error, Some("E0506")).is_err());
    assert!(diagnostics(Some(1), b"", Some("E0499")).is_err());
    assert!(diagnostics(Some(0), b"", Some("E0499")).is_err());
    assert!(diagnostics(Some(1), error, None).is_err());
    assert!(diagnostics(None, error, Some("E0499")).is_err());
    assert!(diagnostics(Some(1), b"invalid json", Some("E0499")).is_err());
}

#[test]
fn recipient_borrow_is_exclusive() -> Result<()> {
    let check = |actions: &str, expected| {
        let probe = format!(
            r#"
            use poly::mlkem::{{preflight::KeyInput, recipient::{{Error, Route, Slot}}}};
            fn consume(slot: &mut Slot<'_>, route: Route<'_>, raw: &mut [u8; 1184])
                -> Result<(), Error>
            {{
                let checked = slot.preflight(119, route, KeyInput::Raw(raw), 1088, 32)?;
                let key = checked.key();
                let plan: &requests::Plan = checked.plan();
                {actions}
                Ok(())
            }}
            "#
        );
        compile(&probe, expected)
    };
    let read = "let _hash: &[u8; 32] = key.hash();";
    let count = "let _report = plan.check(192, |_, size| Some(size));";
    let write = "raw[0] = 0;";
    let revoke = "slot.revoke(route, 7)?;";
    check(&format!("{read} {count} {write} {revoke}"), None)?;
    check(&format!("{count} {revoke} {read}"), Some("E0499"))?;
    check(&format!("{read} {revoke} {count}"), Some("E0499"))?;
    check(&format!("{count} {write} {read}"), Some("E0506"))
}

#[test]
fn recipient_slot_cannot_be_duplicated() -> Result<()> {
    for bound in ["Copy", "Clone"] {
        let probe = format!(
            "fn duplicate() {{
                fn require<T: {bound}>() {{}}
                require::<poly::mlkem::recipient::Slot<'static>>();
            }}"
        );
        compile(&probe, Some("E0277"))?;
    }
    Ok(())
}
