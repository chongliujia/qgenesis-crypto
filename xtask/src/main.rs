//! Project verification entry point. Run from the repository root with cargo xtask.

mod bootstrap;
mod inventory;
mod policy;

use std::{
    env,
    error::Error,
    fs,
    path::Path,
    process::{Command, Stdio},
};

type Result<T> = std::result::Result<T, Box<dyn Error>>;
const MANIFESTS: [&str; 2] = ["Cargo.toml", "xtask/Cargo.toml"];

fn run(command: &mut Command) -> Result<()> {
    eprintln!("+ {command:?}");
    let status = command.status()?;
    if !status.success() {
        return Err(format!("{command:?} failed with {status}").into());
    }
    Ok(())
}

fn capture(command: &mut Command) -> Result<String> {
    let output = command.stderr(Stdio::inherit()).output()?;
    if !output.status.success() {
        return Err(format!("{command:?} failed with {}", output.status).into());
    }
    Ok(String::from_utf8(output.stdout)?)
}

fn cargo(task: &str, manifest: &str) -> Command {
    let mut command = Command::new("cargo");
    command.args([
        task,
        "--manifest-path",
        manifest,
        "--frozen",
        "--workspace",
        "--all-features",
    ]);
    command
}

fn fast() -> Result<()> {
    run(cargo("check", "Cargo.toml").arg("--all-targets"))
}

fn deny(audit: bool) -> Result<()> {
    for manifest in MANIFESTS {
        let mut cmd = Command::new("target/tools/cargo-deny");
        cmd.args([
            "deny",
            "--config",
            "deny.toml",
            "--manifest-path",
            manifest,
            "--workspace",
        ]);
        if audit {
            cmd.args(["--locked", "check"]);
        } else {
            cmd.args(["--frozen", "check", "bans", "licenses", "sources"]);
        }
        run(&mut cmd)?;
    }
    if audit {
        let mut found = false;
        for entry in fs::read_dir("target/audit-home/advisory-dbs")? {
            let path = entry?.path();
            if path.join(".git").is_dir() {
                run(Command::new("git")
                    .arg("-C")
                    .arg(path)
                    .args(["rev-parse", "HEAD"]))?;
                found = true;
            }
        }
        if !found {
            return Err("could not record RustSec database revision".into());
        }
    }
    Ok(())
}

fn policy() -> Result<()> {
    policy::check(Path::new("."))?;
    let hashes = capture(
        Command::new("sha256sum").args(["tests/vectors/math.txt", "tests/vectors/masks.txt"]),
    )?;
    if hashes != fs::read_to_string("tests/vectors/SHA256SUMS")? {
        return Err("reference vector checksums do not match the frozen manifest".into());
    }
    inventory::gates()?;
    deny(false)
}

fn verify() -> Result<()> {
    policy()?;
    for manifest in MANIFESTS {
        run(Command::new("cargo").args([
            "fmt",
            "--manifest-path",
            manifest,
            "--all",
            "--",
            "--check",
        ]))?;
        run(cargo("clippy", manifest).args(["--all-targets", "--", "-D", "warnings"]))?;
    }
    fast()?;
    inventory::test()?;
    run(cargo("doc", "Cargo.toml")
        .env("RUSTDOCFLAGS", "-D warnings")
        .arg("--no-deps"))?;
    run(cargo("test", "Cargo.toml")
        .env("RUSTDOCFLAGS", "-D warnings")
        .arg("--doc"))
}

fn main() -> Result<()> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .ok_or("missing project root")?;
    env::set_current_dir(root)?;
    let mut args = env::args().skip(1);
    match (args.next().as_deref(), args.next()) {
        (Some("bootstrap"), None) => bootstrap::install(),
        (Some("fast"), None) => fast(),
        (Some("policy"), None) => policy(),
        (Some("test"), None) => inventory::test(),
        (Some("verify"), None) => verify(),
        (Some("audit"), None) => deny(true),
        _ => Err("usage: cargo xtask <bootstrap|fast|policy|test|verify|audit>".into()),
    }
}
