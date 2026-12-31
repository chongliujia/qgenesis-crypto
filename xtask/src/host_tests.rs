//! S100, T101, D102, H104 and H106 share a fresh, optimized core test executable.

use crate::{Result, capture, evidence};
use serde_json::{Value, json};
use std::{
    path::{Component, Path, PathBuf},
    process::Command,
};

pub(super) fn executable(output: &str, release: &Path) -> Result<PathBuf> {
    // The core has no dependencies. Require exactly one fresh optimized
    // executable followed by Cargo's successful build terminator.
    let mut lines = output.lines();
    let artifact: Value = serde_json::from_str(lines.next().ok_or("missing host test binary")?)?;
    let end: Value = serde_json::from_str(lines.next().ok_or("missing build result")?)?;
    if lines.next().is_some()
        || end != json!({"reason":"build-finished","success":true})
        || artifact.get("reason") != Some(&json!("compiler-artifact"))
        || artifact.pointer("/target/kind") != Some(&json!(["lib"]))
        || artifact.pointer("/target/name") != Some(&json!("qgenesis_crypto"))
        || artifact.pointer("/profile/test") != Some(&json!(true))
        || artifact.pointer("/profile/opt_level") != Some(&json!("3"))
        || artifact.pointer("/profile/debug_assertions") != Some(&json!(false))
        || artifact.pointer("/profile/overflow_checks") != Some(&json!(true))
        || artifact.get("features") != Some(&json!([]))
        || artifact.get("fresh") != Some(&json!(false))
    {
        return Err("unexpected host test build".into());
    }
    let path = Path::new(
        artifact
            .get("executable")
            .and_then(Value::as_str)
            .ok_or("no test executable")?,
    );
    let rel = path.strip_prefix(release)?;
    if rel.as_os_str().is_empty()
        || !rel.components().all(|c| matches!(c, Component::Normal(_)))
        || artifact.get("filenames") != Some(&json!([path]))
    {
        return Err("unexpected host test path".into());
    }
    Ok(path.to_owned())
}

pub(super) fn build(root: &Path, dir: &Path, host: &str) -> Result<PathBuf> {
    let intermediate = dir.join("intermediate");
    let output = capture(
        Command::new("cargo")
            .args([
                "test",
                "--lib",
                "--release",
                "--frozen",
                "--target",
                host,
                "--no-run",
                "--message-format=json-render-diagnostics",
            ])
            .env("CARGO_HOME", dir.join("home"))
            .env("CARGO_TARGET_DIR", dir.join("target"))
            .env("CARGO_BUILD_BUILD_DIR", &intermediate)
            .env("RUSTC", "rustc")
            .env("CARGO_ENCODED_RUSTFLAGS", evidence::remap(root)?),
    )
    .map_err(|e| format!("host test compilation: {e}"))?;
    let file = executable(&output, &intermediate.join(host).join("release"))?;
    if file.canonicalize()? != file || evidence::file_size(&file)? == 0 {
        return Err("invalid host test artifact".into());
    }
    Ok(file)
}
