//! Exercise the same Cargo metadata path as the real gate with isolated fixtures.

use super::*;
use std::path::PathBuf;

struct Fixture(PathBuf);

impl Drop for Fixture {
    fn drop(&mut self) {
        if let Err(error) = fs::remove_dir_all(&self.0) {
            eprintln!("failed to remove {}: {error}", self.0.display());
        }
    }
}

fn fixture(case: &str) -> Result<Fixture> {
    let path = std::env::temp_dir().join(format!("qgenesis-{}-{case}", std::process::id()));
    fs::create_dir(&path)?;
    let dir = Fixture(path);
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .ok_or("no project root")?;
    for file in ["Cargo.toml", "Cargo.lock", "rust-toolchain.toml"] {
        fs::copy(root.join(file), dir.0.join(file))?;
    }
    fs::create_dir(dir.0.join("src"))?;
    fs::write(dir.0.join("src/lib.rs"), "")?;
    check(&dir.0)?;
    Ok(dir)
}

fn reject(dir: &Fixture, reason: &str) {
    let error = check(&dir.0).err().map(|e| e.to_string());
    assert!(
        error.as_ref().is_some_and(|e| e.starts_with(reason)),
        "{error:?}"
    );
}

#[test]
fn rejects_build_scripts() -> Result<()> {
    let dir = fixture("build")?;
    fs::write(dir.0.join("build.rs"), "")?;
    reject(&dir, "unexpected target");
    Ok(())
}

#[test]
fn rejects_missing_lint_inheritance() -> Result<()> {
    let dir = fixture("lint")?;
    let path = dir.0.join("Cargo.toml");
    let manifest = fs::read_to_string(&path)?.replace("[lints]\nworkspace = true", "");
    fs::write(path, manifest)?;
    reject(&dir, "root package must inherit");
    Ok(())
}

#[test]
fn rejects_modified_vectors() -> Result<()> {
    let dir = fixture("vectors")?;
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .ok_or("no project root")?;
    fs::create_dir_all(dir.0.join("tests/vectors"))?;
    for file in VECTORS.iter().copied().chain(["tests/vectors/SHA256SUMS"]) {
        fs::copy(root.join(file), dir.0.join(file))?;
    }
    check_vectors(&dir.0)?;
    for file in VECTORS {
        let copy = dir.0.join(file);
        fs::write(&copy, "altered\n")?;
        assert!(check_vectors(&dir.0).is_err(), "accepted changes to {file}");
        fs::copy(root.join(file), copy)?;
    }
    Ok(())
}

#[test]
fn rejects_dev_dependencies() -> Result<()> {
    let dir = fixture("dev")?;
    let helper = dir.0.join("helper");
    fs::create_dir(&helper)?;
    fs::write(helper.join("lib.rs"), "")?;
    fs::write(
        helper.join("Cargo.toml"),
        "[package]\nname = 'helper'\nversion = '0.0.1'\n[lib]\npath = 'lib.rs'\n",
    )?;
    let path = dir.0.join("Cargo.toml");
    let mut manifest = fs::read_to_string(&path)?;
    manifest.push_str("\n[dev-dependencies]\nhelper = { path = 'helper' }\n");
    fs::write(path, manifest)?;
    crate::run(
        Command::new("cargo")
            .current_dir(&dir.0)
            .args(["generate-lockfile", "--offline"]),
    )?;
    reject(&dir, "expected one package");
    Ok(())
}
