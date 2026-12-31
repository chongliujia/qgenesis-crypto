//! Validate the library's declared and resolved graph and its frozen test vectors.

use crate::{Result, capture};
use serde_json::Value;
use std::{fs, path::Path, process::Command};

// Keep the required files independent of the manifest being verified.
pub(crate) const VECTORS: &[&str] = &[
    "tests/vectors/math.txt",
    "tests/vectors/masks.txt",
    "tests/vectors/hamming.txt",
    "tests/vectors/shake256-1600.txt",
    "tests/vectors/keccak-f1600.txt",
    "tests/vectors/sha3-shake.txt",
    "tests/vectors/ntt.txt",
    "tests/vectors/public-matrix.txt",
    "tests/vectors/mldsa-format.txt",
    "tests/vectors/mldsa-verify.txt",
    "tests/vectors/mldsa-transfer.txt",
    "tests/vectors/sha2.txt",
    "tests/vectors/slh-verify.txt",
    "tests/vectors/mlkem-exchange.txt",
    "tests/vectors/transfer-signatures.txt",
    "tests/vectors/sha3-256-interop.txt",
    "tests/vectors/mlkem-check.txt",
    "tests/vectors/mlkem-updates.txt",
    "tests/vectors/mlkem-admin.txt",
    "tests/vectors/mlkem-matrix.txt",
    "tests/vectors/transfer-history.txt",
    "tests/vectors/document-signatures.txt",
];

pub(crate) fn sha256_command() -> Command {
    if cfg!(target_os = "macos") {
        let mut cmd = Command::new("shasum");
        cmd.args(["-a", "256"]);
        cmd
    } else {
        Command::new("sha256sum")
    }
}

pub fn check_vectors(root: &Path) -> Result<()> {
    let hashes = capture(sha256_command().args(VECTORS).current_dir(root))?;
    if hashes != fs::read_to_string(root.join("tests/vectors/SHA256SUMS"))? {
        return Err("reference vector checksums do not match the frozen manifest".into());
    }
    Ok(())
}

fn read_toml(path: &Path) -> Result<Value> {
    Ok(toml::from_str(&fs::read_to_string(path)?)?)
}

pub fn check(root: &Path) -> Result<()> {
    let toolchain = read_toml(&root.join("rust-toolchain.toml"))?;
    let pinned = toolchain
        .pointer("/toolchain/channel")
        .and_then(Value::as_str)
        .ok_or("missing toolchain pin")?;
    let version = capture(Command::new("rustc").arg("--version").current_dir(root))?;
    if version.split_whitespace().nth(1) != Some(pinned) {
        return Err(format!("expected rustc {pinned}, got {version}").into());
    }

    let manifest_path = root.join("Cargo.toml").canonicalize()?;
    let manifest = read_toml(&manifest_path)?;
    if manifest.get("lints") != Some(&serde_json::json!({"workspace": true})) {
        return Err("root package must inherit workspace lints".into());
    }
    if manifest
        .pointer("/workspace/lints/rust/unsafe_code")
        .and_then(Value::as_str)
        != Some("forbid")
    {
        return Err("unsafe_code must remain forbidden".into());
    }
    if let Some(deps) = manifest.pointer("/workspace/dependencies")
        && !deps.as_object().is_some_and(|items| items.is_empty())
    {
        return Err("workspace dependency declarations require review".into());
    }
    let raw = capture(Command::new("cargo").current_dir(root).args([
        "metadata",
        "--frozen",
        "--format-version",
        "1",
        "--all-features",
    ]))?;
    check_graph(&serde_json::from_str(&raw)?, &manifest_path)
}

fn array<'a>(data: &'a Value, key: &str) -> Result<&'a [Value]> {
    data.pointer(key)
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .ok_or_else(|| format!("missing or malformed Cargo array {key}").into())
}

fn check_graph(graph: &Value, manifest: &Path) -> Result<()> {
    let [package] = array(graph, "/packages")? else {
        return Err("expected one package in the resolved graph".into());
    };
    let id = package
        .get("id")
        .and_then(Value::as_str)
        .ok_or("missing package ID")?;
    if array(graph, "/workspace_members")? != [id]
        || package.get("name").and_then(Value::as_str) != Some("qgenesis-crypto")
        || package.get("source") != Some(&Value::Null)
        || package
            .get("manifest_path")
            .and_then(Value::as_str)
            .map(Path::new)
            != Some(manifest)
    {
        return Err("unexpected root package or source".into());
    }
    if !array(package, "/publish")?.is_empty() {
        return Err("publishing must be disabled".into());
    }
    if !array(package, "/dependencies")?.is_empty()
        || !package
            .get("features")
            .and_then(Value::as_object)
            .is_some_and(|f| f.is_empty())
    {
        return Err("declared dependencies and features require review".into());
    }
    for target in array(package, "/targets")? {
        let kind = array(target, "/kind")?;
        if kind != ["lib"] && kind != ["test"] {
            return Err(format!("unexpected target: {target}").into());
        }
    }
    let [node] = array(graph, "/resolve/nodes")? else {
        return Err("expected a single resolved node".into());
    };
    if node.get("id").and_then(Value::as_str) != Some(id) || !array(node, "/deps")?.is_empty() {
        return Err("unexpected resolved dependency edge".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests;
