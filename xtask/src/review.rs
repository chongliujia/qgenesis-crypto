//! Portable, unsigned review inputs for a fixed, public working tree.

mod changes;

use crate::{Result, evidence, policy};
use serde_json::json;
use std::{
    fs,
    io::{self, Read, Write},
    path::Path,
};

const FILES: &[&str] = &[
    ".gitattributes",
    ".gitignore",
    ".cargo/config.toml",
    "AGENTS.md",
    "LICENSE",
    "README.md",
    "SECURITY.md",
    "clippy.toml",
    "deny.toml",
    "rustfmt.toml",
    "rust-toolchain.toml",
    "Cargo.toml",
    "Cargo.lock",
    "xtask/Cargo.toml",
    "xtask/Cargo.lock",
];
const TREES: &[&str] = &["src", "tests", "specs", "docs", ".github", "xtask/src"];
const MANIFEST: &str = "tests/vectors/SHA256SUMS";
const LIMIT: usize = 160 * 1024;
const ENTRIES: usize = 512;

fn component(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with('.')
        && name != "target"
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

fn included(name: &str) -> bool {
    matches!(
        name.rsplit_once('.').map(|(_, extension)| extension),
        Some("rs" | "md" | "c" | "go" | "py" | "svg" | "yml" | "yaml")
    ) || matches!(name, MANIFEST | ".github/CODEOWNERS")
        || policy::VECTORS.contains(&name)
}

fn directory(path: &Path) -> Result<()> {
    if !path.symlink_metadata()?.is_dir() {
        return Err("expected a regular review directory".into());
    }
    Ok(())
}

fn collect(root: &Path, dir: &Path, remaining: &mut usize, files: &mut Vec<String>) -> Result<()> {
    directory(&root.join(dir))?;
    for entry in fs::read_dir(root.join(dir))? {
        *remaining = remaining.checked_sub(1).ok_or("too many review inputs")?;
        let entry = entry?;
        let path = dir.join(entry.file_name());
        let name = path.to_str().ok_or("invalid review path")?;
        let leaf = path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or("invalid filename")?;
        if name.len() > 200 || path.components().count() > 8 || !component(leaf) {
            return Err("unsupported review path".into());
        }
        let kind = entry.file_type()?;
        if kind.is_dir() {
            collect(root, &path, remaining, files)?;
        } else if kind.is_file() && included(name) {
            files.push(name.to_owned());
        } else {
            return Err("unexpected review input".into());
        }
    }
    Ok(())
}

pub(crate) fn snapshot(root: &Path) -> Result<Vec<u8>> {
    // Check intermediate directories before inspecting their children.
    for parent in [".cargo", "xtask"] {
        directory(&root.join(parent))?;
    }
    let mut files: Vec<_> = FILES.iter().map(|&name| name.to_owned()).collect();
    let mut remaining = ENTRIES - FILES.len();
    for tree in TREES {
        collect(root, Path::new(tree), &mut remaining, &mut files)?;
    }
    let mut budget = 128_u64 * 1024 * 1024;
    for path in &files {
        budget = budget
            .checked_sub(evidence::file_size(&root.join(path))?)
            .ok_or("review tree is too large")?;
    }
    policy::check_vectors(root)?;
    let names: Vec<_> = files.iter().map(String::as_str).collect();
    let digests = evidence::hashes(root, &names)?;
    let mut bytes = serde_json::to_vec(&json!({"files": digests, "schema": "qgenesis.review.v1"}))?;
    bytes.push(b'\n');
    if bytes.len() > LIMIT {
        return Err("review manifest is too large".into());
    }
    Ok(bytes)
}

fn read_manifest(input: impl Read) -> Result<Vec<u8>> {
    let mut supplied = Vec::new();
    input
        .take(u64::try_from(LIMIT)? + 1)
        .read_to_end(&mut supplied)?;
    if supplied.len() > LIMIT {
        return Err("review manifest is too large".into());
    }
    Ok(supplied)
}

fn check(root: &Path, input: impl Read) -> Result<()> {
    // Input is never parsed as paths. A second spelling of the same JSON
    // (including a duplicate key) must not match the exact reviewed bytes.
    if read_manifest(input)? != snapshot(root)? {
        return Err("review manifest does not match the local snapshot".into());
    }
    Ok(())
}

pub(crate) fn run(mode: Option<&str>) -> Result<()> {
    let root = Path::new(".");
    match mode {
        None => {
            let bytes = snapshot(root)?;
            let mut out = io::stdout().lock();
            out.write_all(&bytes)?;
            out.flush()?;
            Ok(())
        }
        Some("check") => check(root, io::stdin().lock()),
        Some("changes") => changes::report(root, io::stdin().lock(), io::stdout().lock()),
        _ => Err("usage: cargo xtask review [check|changes]".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scratch::Scratch;
    use std::collections::BTreeMap;

    const ABC: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

    fn fixture() -> Result<Scratch> {
        let temp = Scratch::new()?;
        let root = temp.path();
        for dir in TREES.iter().chain(&[".cargo", "tests/vectors"]) {
            fs::create_dir_all(root.join(dir))?;
        }
        for name in FILES.iter().chain(policy::VECTORS) {
            fs::write(root.join(name), b"abc")?;
        }
        let mut manifest = String::new();
        for path in policy::VECTORS {
            manifest.push_str(&format!("{ABC}  {path}\n"));
        }
        fs::write(root.join(MANIFEST), manifest)?;
        Ok(temp)
    }

    #[test]
    fn review_tracks_inputs() -> Result<()> {
        let temp = fixture()?;
        let root = temp.path();
        let test = root.join("tests/case.rs");
        fs::write(&test, b"abc")?;
        let bytes = snapshot(root)?;
        let text = std::str::from_utf8(&bytes)?;
        assert!(text.starts_with("{\"files\":{\".cargo/config.toml\":"));
        assert!(text.ends_with("},\"schema\":\"qgenesis.review.v1\"}\n"));
        assert!(text.contains(&format!("\"tests/case.rs\":\"{ABC}\"")));
        fs::create_dir(root.join("target"))?;
        fs::write(root.join("target/cache.rs"), b"not a source")?;
        check(root, bytes.as_slice())?;
        fs::write(&test, b"abd")?;
        assert!(check(root, bytes.as_slice()).is_err());
        fs::remove_file(&test)?;
        assert!(check(root, bytes.as_slice()).is_err());
        fs::write(&test, b"abc")?;
        check(root, bytes.as_slice())?;
        fs::write(root.join("specs/extra.md"), b"abc")?;
        assert!(check(root, bytes.as_slice()).is_err());
        fs::write(
            root.join(policy::VECTORS.first().ok_or("no vectors")?),
            b"abd",
        )?;
        assert!(snapshot(root).is_err());
        Ok(())
    }

    #[test]
    fn rejects_unsafe_tree() -> Result<()> {
        let temp = fixture()?;
        let root = temp.path();
        for name in ["src/a b.rs", "docs/.local.md", "tests/a.bin"] {
            fs::write(root.join(name), b"abc")?;
            assert!(snapshot(root).is_err());
            fs::remove_file(root.join(name))?;
        }
        let dir = Path::new("src");
        let path = root.join("src/one.rs");
        fs::write(&path, b"abc")?;
        collect(root, dir, &mut 1, &mut Vec::new())?;
        assert!(collect(root, dir, &mut 0, &mut Vec::new()).is_err());
        fs::File::create(&path)?.set_len(32 * 1024 * 1024 + 1)?;
        assert!(snapshot(root).is_err());
        #[cfg(unix)]
        {
            fs::remove_file(path)?;
            std::os::unix::fs::symlink("../README.md", root.join("src/link.rs"))?;
            assert!(snapshot(root).is_err());
            fs::remove_file(root.join("src/link.rs"))?;
            fs::rename(root.join(".cargo"), root.join("config"))?;
            std::os::unix::fs::symlink("config", root.join(".cargo"))?;
            assert!(snapshot(root).is_err());
        }
        Ok(())
    }

    #[test]
    fn requires_exact_manifest() -> Result<()> {
        let temp = fixture()?;
        let root = temp.path();
        let bytes = snapshot(root)?;
        let valid = std::str::from_utf8(&bytes)?;
        let duplicate = valid.replacen('{', "{\"files\":{},", 1);
        for bad in [
            "",
            "not JSON",
            valid.trim_end(),
            &format!("{valid}\n"),
            &duplicate,
        ] {
            assert!(check(root, bad.as_bytes()).is_err());
        }
        let oversized = vec![0; LIMIT + 2];
        let mut input = oversized.as_slice();
        assert!(check(root, &mut input).is_err());
        assert_eq!(input.len(), 1);
        assert!(run(Some("approve")).is_err());
        Ok(())
    }

    #[test]
    fn ordered_changes() -> Result<()> {
        const EMPTY: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        let temp = fixture()?;
        let root = temp.path();
        fs::write(root.join("specs/old.md"), b"abc")?;
        fs::write(root.join("xtask/src/rule.rs"), b"abc")?;
        let baseline = snapshot(root)?;
        let header =
            "For review only. No approval granted.\nstatus category path old_sha256 new_sha256\n";
        let mut output = Vec::new();
        changes::report(root, baseline.as_slice(), &mut output)?;
        assert_eq!(
            output,
            format!("{header}added=0 modified=0 deleted=0\n").as_bytes()
        );

        fs::write(root.join("Cargo.toml"), b"")?;
        fs::remove_file(root.join("specs/old.md"))?;
        fs::write(root.join("src/code.rs"), b"abc")?;
        fs::write(root.join("tests/case.rs"), b"abc")?;
        fs::write(root.join("xtask/src/rule.rs"), b"")?;
        output.clear();
        changes::report(root, baseline.as_slice(), &mut output)?;
        let expected = format!(
            "{header}M config Cargo.toml {ABC} {EMPTY}\n\
             D docs specs/old.md {ABC} -\n\
             A implementation src/code.rs - {ABC}\n\
             A tests tests/case.rs - {ABC}\n\
             M gates xtask/src/rule.rs {ABC} {EMPTY}\n\
             added=2 modified=2 deleted=1\n"
        );
        assert_eq!(output, expected.as_bytes());
        assert!(check(root, baseline.as_slice()).is_err());
        Ok(())
    }

    // Historical manifests need not contain vectors added in a later tree.
    fn historical() -> BTreeMap<String, String> {
        FILES
            .iter()
            .copied()
            .chain([MANIFEST, "src/a.rs"])
            .map(|name| (name.to_owned(), ABC.to_owned()))
            .collect()
    }

    fn encode(files: &BTreeMap<String, String>) -> String {
        format!(
            "{}\n",
            json!({"files": files, "schema": "qgenesis.review.v1"})
        )
    }

    #[test]
    fn rejects_bad_baselines() -> Result<()> {
        let temp = fixture()?;
        let reject = |text: &str| {
            let mut output = Vec::new();
            assert!(changes::report(temp.path(), text.as_bytes(), &mut output).is_err());
            assert!(output.is_empty());
        };
        let valid = encode(&historical());
        changes::report(temp.path(), valid.as_bytes(), io::sink())?;
        let pair = format!("\"src/a.rs\":\"{ABC}\"");
        for bad in [
            String::new(),
            valid.trim_end().to_owned(),
            format!("{valid}\n"),
            valid.replace("review.v1", "review.v2"),
            valid.replacen('{', "{\"files\":{},", 1),
            valid.replace(&pair, &format!("{pair},{pair}")),
            valid.replace(&pair, "\"src/a.rs\":null"),
            valid.replace("src/a.rs", "src\\/a.rs"),
            valid.replace("src/a.rs", "docs/a.md"),
            valid.replacen(ABC, &ABC.to_uppercase(), 1),
            valid.replacen(ABC, "123", 1),
            valid.replacen(ABC, &"g".repeat(64), 1),
        ] {
            reject(&bad);
        }
        for path in [
            "/src/a.rs",
            "src/../a.rs",
            "src//b.rs",
            "src/.b.rs",
            "src/target/a.rs",
            "src/a.rs/b.rs",
            "src/a b.rs",
            "src/b\\c.rs",
            "docs/a\n.md",
            "other/a.md",
            "tests/vectors/unknown.txt",
            "xtask/a.rs",
            "src/a/b/c/d/e/f/g/h.rs",
            &format!("src/{}.rs", "a".repeat(194)),
        ] {
            let mut files = historical();
            files.insert(path.to_owned(), ABC.to_owned());
            reject(&encode(&files));
        }
        for missing in [MANIFEST, "Cargo.toml"] {
            let mut files = historical();
            files.remove(missing);
            reject(&encode(&files));
        }
        Ok(())
    }

    #[test]
    fn limits_change_inputs() -> Result<()> {
        let temp = fixture()?;
        let mut files = historical();
        files.insert(format!("src/{}.rs", "a".repeat(193)), ABC.to_owned());
        // tests/vectors accounts for one implied directory.
        for i in 0..ENTRIES - files.len() - 1 {
            files.insert(format!("tests/{i}.rs"), ABC.to_owned());
        }
        changes::report(temp.path(), encode(&files).as_bytes(), io::sink())?;
        files.insert("tests/extra.rs".to_owned(), ABC.to_owned());
        assert!(changes::report(temp.path(), encode(&files).as_bytes(), io::sink()).is_err());
        let oversized = vec![0; LIMIT + 2];
        let mut input = oversized.as_slice();
        assert!(changes::report(temp.path(), &mut input, io::sink()).is_err());
        assert_eq!(input.len(), 1);
        Ok(())
    }
}
