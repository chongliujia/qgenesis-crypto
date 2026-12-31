//! Local, unsigned evidence for a fresh host release build (Chapter 029).

use crate::{Result, capture, policy, scratch::Scratch};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    fs,
    io::{self, Write},
    path::Path,
    process::{Command, Stdio},
};

const CORE: [&str; 4] = [
    "Cargo.toml",
    "Cargo.lock",
    "rust-toolchain.toml",
    ".cargo/config.toml",
];
const MANIFEST: &str = "tests/vectors/SHA256SUMS";
pub(super) const LIB: &str = "libqgenesis_crypto.rlib";
const REMAPPED_ROOT: &str = "/qgenesis";

pub(super) fn file_size(path: &Path) -> Result<u64> {
    let metadata = path.symlink_metadata()?;
    if !metadata.is_file() || metadata.len() > 32 * 1024 * 1024 {
        return Err("expected a regular file of at most 32 MiB".into());
    }
    Ok(metadata.len())
}

fn sources(root: &Path, dir: &Path, budget: &mut usize, files: &mut Vec<String>) -> Result<()> {
    if dir.components().count() > 8 || !root.join(dir).symlink_metadata()?.is_dir() {
        return Err("invalid source directory or excessive depth".into());
    }
    for entry in fs::read_dir(root.join(dir))? {
        *budget = budget.checked_sub(1).ok_or("too many source entries")?;
        let entry = entry?;
        let path = dir.join(entry.file_name());
        let name = path.to_str().ok_or("invalid source path")?;
        if name.len() > 200
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"./_-".contains(&b))
        {
            return Err("unsupported source path".into());
        }
        let kind = entry.file_type()?;
        if kind.is_dir() {
            sources(root, &path, budget, files)?;
        } else if !kind.is_file() {
            return Err("unexpected non-file in source tree".into());
        } else if name.ends_with(".rs") {
            files.push(name.to_owned());
        }
    }
    Ok(())
}

fn lower_hex(s: &str) -> bool {
    s.bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn records(text: &str, paths: &[&str]) -> Result<BTreeMap<String, String>> {
    let mut result = BTreeMap::new();
    let mut lines = text
        .strip_suffix('\n')
        .ok_or("incomplete digest output")?
        .split('\n');
    for &path in paths {
        let (digest, name) = lines
            .next()
            .and_then(|s| s.split_once("  "))
            .ok_or("missing digest")?;
        if name != path || digest.len() != 64 || !lower_hex(digest) {
            return Err("malformed or misattributed SHA-256 digest".into());
        }
        result.insert(path.to_owned(), digest.to_owned());
    }
    if lines.next().is_some() || result.len() != paths.len() {
        return Err("extra or duplicate digest record".into());
    }
    Ok(result)
}

pub(super) fn hashes(root: &Path, paths: &[&str]) -> Result<BTreeMap<String, String>> {
    for path in paths {
        file_size(&root.join(path))?;
    }
    let text = capture(policy::sha256_command().current_dir(root).args(paths))?;
    records(&text, paths)
}

fn revision(head: &str, dirty: bool) -> Result<Value> {
    let head = head.trim();
    if !matches!(head.len(), 40 | 64) || !lower_hex(head) {
        return Err("invalid Git revision".into());
    }
    Ok(json!({"head": head, "dirty": dirty}))
}

fn git_state(root: &Path) -> Result<Value> {
    // Do not attribute an exported snapshot to an enclosing Git repository.
    match root.join(".git").symlink_metadata() {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Value::Null),
        Err(e) => return Err(e.into()),
        Ok(m) if !m.is_dir() && !m.is_file() => return Err("invalid Git metadata".into()),
        _ => {}
    }
    let mut git = Command::new("git");
    let head = capture(
        git.current_dir(root)
            .args(["rev-parse", "--verify", "HEAD"]),
    )?;
    let changes = capture(Command::new("git").current_dir(root).args([
        "--no-optional-locks",
        "status",
        "--porcelain=v1",
        "--untracked-files=normal",
    ]))?;
    revision(&head, !changes.is_empty())
}

fn vectors(root: &Path) -> Result<Value> {
    for name in ["tests", "tests/vectors"] {
        if !root.join(name).symlink_metadata()?.is_dir() {
            return Err("invalid vector directory".into());
        }
    }
    for path in policy::VECTORS {
        file_size(&root.join(path))?;
    }
    let manifest = hashes(root, &[MANIFEST])?
        .remove(MANIFEST)
        .ok_or("missing vector digest")?;
    policy::check_vectors(root)?;
    Ok(json!({"count": policy::VECTORS.len(), "manifest_sha256": manifest}))
}

fn inputs() -> Result<Value> {
    let root = Path::new(".");
    for dir in [".cargo", "xtask"] {
        if !Path::new(dir).symlink_metadata()?.is_dir() {
            return Err("invalid configuration directory".into());
        }
    }
    let mut files = Vec::new();
    sources(root, Path::new("src"), &mut 512, &mut files)?;
    let mut paths = CORE.to_vec();
    paths.extend(files.iter().map(String::as_str));
    Ok(json!({
        "schema": "qgenesis.local-build.v1",
        "git": git_state(root)?,
        "core_inputs": hashes(root, &paths)?,
        "tools": hashes(root, &["xtask/Cargo.toml", "xtask/Cargo.lock"])?,
        "vectors": vectors(root)?,
    }))
}

pub(super) fn remap(root: &Path) -> Result<String> {
    // One controlled rustc flag for this isolated build. The encoded flag
    // separator must never let a workspace name introduce another argument.
    let root = root
        .to_str()
        .filter(|s| !s.contains(['\x1f', '=']))
        .ok_or("unsupported path for rustc remapping")?;
    Ok(format!("--remap-path-prefix={root}={REMAPPED_ROOT}"))
}

pub(super) fn build(root: &Path, dir: &Path, host: &str) -> Result<Value> {
    if ["RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS"]
        .iter()
        .any(|key| std::env::var_os(key).is_some_and(|v| !v.is_empty()))
    {
        eprintln!(
            "evidence build uses only its recorded path remapping, ignoring custom Rust flags"
        );
    }
    let status = Command::new("cargo")
        .current_dir(root)
        .args([
            "build",
            "--quiet",
            "--lib",
            "--release",
            "--frozen",
            "--target",
            host,
        ])
        .env("CARGO_HOME", dir.join("home"))
        .env("RUSTC", "rustc")
        .env("CARGO_ENCODED_RUSTFLAGS", remap(root)?)
        .env("CARGO_TARGET_DIR", dir.join("target"))
        .env("CARGO_BUILD_BUILD_DIR", dir.join("intermediate"))
        .stdout(Stdio::null())
        .status()?;
    if !status.success() {
        return Err(format!("release build failed with {status}").into());
    }
    artifact(&dir.join("target").join(host).join("release"))
}

pub(super) fn artifact(out: &Path) -> Result<Value> {
    let bytes = file_size(&out.join(LIB))?;
    if bytes == 0 {
        return Err("empty build artifact".into());
    }
    let digest = hashes(out, &[LIB])?
        .remove(LIB)
        .ok_or("missing artifact digest")?;
    Ok(json!({"name": LIB, "bytes": bytes, "sha256": digest}))
}

pub(super) fn configuration(root: &Path) -> Result<(String, Value)> {
    let version = capture(Command::new("rustc").current_dir(root).arg("-vV"))?;
    let host = version
        .lines()
        .find_map(|s| s.strip_prefix("host: "))
        .ok_or("missing rustc host")?;
    if host.is_empty()
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
    {
        return Err("invalid host triple".into());
    }
    let cargo = capture(Command::new("cargo").current_dir(root).arg("--version"))?;
    let build = json!({
        "rustc": version.lines().next(), "cargo": cargo.trim(), "target": host,
        "profile": "release", "frozen": true, "remapped_root": REMAPPED_ROOT
    });
    Ok((host.to_owned(), build))
}

pub(crate) fn run() -> Result<()> {
    let mut report = inputs()?;
    let root = std::env::current_dir()?;
    policy::check(&root)?;
    let (host, config) = configuration(&root)?;
    let dir = Scratch::new()?;
    let artifact = build(&root, dir.path(), &host)?;
    if inputs()? != report {
        return Err("inputs or Git state changed during build".into());
    }
    let fields = report.as_object_mut().ok_or("missing report fields")?;
    fields.insert("build".into(), config);
    fields.insert("artifact".into(), artifact);
    writeln!(
        io::stdout().lock(),
        "{}",
        serde_json::to_string_pretty(&report)?
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const ABC: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

    #[test]
    fn digest_records_are_strict() -> Result<()> {
        let valid = format!("{ABC}  f.rs\n");
        assert_eq!(
            records(&valid, &["f.rs"])?.remove("f.rs").as_deref(),
            Some(ABC)
        );
        for bad in [
            valid.trim_end().to_owned(),
            format!("{ABC}  g.rs\n"),
            format!("{ABC}0  f.rs\n"),
            format!("{}  f.rs\n", ABC.to_uppercase()),
            valid.repeat(2),
        ] {
            assert!(records(&bad, &["f.rs"]).is_err());
        }
        assert!(records(&valid, &["f.rs", "g.rs"]).is_err());
        assert!(records(&valid.repeat(2), &["f.rs", "f.rs"]).is_err());
        Ok(())
    }

    #[test]
    fn bounded_sources() -> Result<()> {
        let temp = Scratch::new()?;
        let root = temp.path();
        fs::create_dir_all(root.join("src/hash"))?;
        let file = root.join("src/hash/lib.rs");
        fs::write(&file, b"abc")?;
        let src = Path::new("src");
        let mut files = Vec::new();
        sources(root, src, &mut 2, &mut files)?;
        assert_eq!(files, ["src/hash/lib.rs"]);
        assert!(sources(root, src, &mut 1, &mut Vec::new()).is_err());
        let recorded = hashes(root, &["src/hash/lib.rs"])?;
        assert_eq!(
            recorded.get("src/hash/lib.rs").map(String::as_str),
            Some(ABC)
        );
        fs::write(&file, b"changed")?;
        assert_ne!(hashes(root, &["src/hash/lib.rs"])?, recorded);
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&file, root.join("src/link.rs"))?;
            assert!(sources(root, src, &mut 3, &mut Vec::new()).is_err());
        }
        Ok(())
    }

    #[test]
    fn rejects_changed_vectors() -> Result<()> {
        let temp = Scratch::new()?;
        let root = temp.path();
        fs::create_dir_all(root.join("tests/vectors"))?;
        let mut manifest = String::new();
        for name in policy::VECTORS {
            fs::write(root.join(name), b"abc")?;
            manifest.push_str(&format!("{ABC}  {name}\n"));
        }
        fs::write(root.join(MANIFEST), manifest)?;
        assert_eq!(
            vectors(root)?.get("count"),
            Some(&json!(policy::VECTORS.len()))
        );
        let file = root.join(policy::VECTORS.first().ok_or("no vectors")?);
        fs::write(&file, b"abd")?;
        assert!(vectors(root).is_err());
        fs::write(file, b"abc")?;
        fs::write(root.join(MANIFEST), [])?;
        assert!(vectors(root).is_err());
        Ok(())
    }

    #[test]
    fn git_state_and_snapshot() -> Result<()> {
        let temp = Scratch::new()?;
        assert_eq!(git_state(temp.path())?, Value::Null);
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink("missing", temp.path().join(".git"))?;
            assert!(git_state(temp.path()).is_err());
        }
        for size in [40, 64] {
            let head = "a".repeat(size);
            for dirty in [false, true] {
                assert_eq!(
                    revision(&head, dirty)?,
                    json!({"head": head, "dirty": dirty})
                );
            }
        }
        assert!(revision("HEAD", false).is_err());
        assert!(revision(&"z".repeat(40), true).is_err());
        Ok(())
    }
}
