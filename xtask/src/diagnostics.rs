//! Require the exact rustc exit status and error code before inspecting spans.

use crate::Result;
use serde_json::Value;

pub(crate) fn check(
    status: Option<i32>,
    stderr: &[u8],
    expected: Option<&str>,
) -> Result<Option<Value>> {
    let mut diagnostic = None;
    let mut codes = Vec::new();
    for line in std::str::from_utf8(stderr)?.lines() {
        let entry: Value = serde_json::from_str(line)?;
        match entry.get("level").and_then(Value::as_str) {
            Some("error") => {
                if let Some(code) = entry.pointer("/code/code").and_then(Value::as_str) {
                    codes.push(code.to_owned());
                    diagnostic = Some(entry);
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
    Ok(diagnostic)
}
