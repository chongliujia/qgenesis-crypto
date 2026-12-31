//! Project verification entry point. Run from the repository root with cargo xtask.

mod abi;
mod bootstrap;
mod candidate;
mod diagnostics;
#[path = "../../tests/support/document_io.rs"]
mod document_io;
mod evidence;
mod frames;
#[path = "../../tests/support/hex.rs"]
mod hex;
use hex::decode_hex;
#[path = "../../tests/support/history_vectors.rs"]
mod history_vectors;
mod host_tests;
mod interop;
mod inventory;
mod journal;
mod kem_interop;
#[path = "../../tests/support/ledger.rs"]
mod ledger;
mod offline;
mod openssl;
mod policy;
mod portable;
mod reproduce;
mod review;
mod rust_api;
mod sbom;
mod scratch;
mod session;
mod signature_interop;
#[path = "../../tests/support/signed_stream.rs"]
mod signed_stream;
mod stack;
mod transfer;
#[path = "../../tests/support/transfer_history.rs"]
mod transfer_history;
mod transfer_interop;
mod transfer_stream;
#[cfg(test)]
mod verification;
mod wire;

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
    policy::check_vectors(Path::new("."))?;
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
        .arg("--doc"))?;
    offline::check()?;
    candidate::run(None)
}

fn main() -> Result<()> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .ok_or("missing project root")?;
    env::set_current_dir(root)?;
    let mut args = env::args().skip(1);
    let task = args.next();
    if task.as_deref() == Some("journal") {
        return journal::run(&env::args_os().skip(2).take(4).collect::<Vec<_>>());
    }
    if task.as_deref() == Some("wire") {
        return wire::run(&args.take(5).collect::<Vec<_>>());
    }
    match (task.as_deref(), args.next().as_deref(), args.next()) {
        (Some("candidate"), mode, None) => candidate::run(mode),
        (Some("bootstrap"), None, None) => bootstrap::install(),
        (Some("fast"), None, None) => fast(),
        (Some("policy"), None, None) => policy(),
        (Some("test"), None, None) => inventory::test(),
        (Some("verify"), None, None) => verify(),
        (Some("audit"), None, None) => deny(true),
        (Some("abi"), None, None) => abi::run(),
        (Some("interop"), selection, None) => interop::run(selection),
        (Some("rust-api"), None, None) => rust_api::run(),
        (Some("kem-interop"), None, None) => kem_interop::run(),
        (Some("signature-interop"), None, None) => signature_interop::run(),
        (Some("document-interop"), None, None) => signature_interop::document::run(),
        (Some("document"), Some("recover"), None) => signature_interop::document::recover(),
        (Some("document"), Some("roundtrip"), None) => signature_interop::document::roundtrip::run(),
        (Some("document"), Some(action), None) => signature_interop::document::pipe::run(action),
        (Some("transfer-interop"), None, None) => transfer_interop::run(),
        (Some("evidence"), None, None) => evidence::run(),
        (Some("sbom"), Some(scope), None) => sbom::run(scope),
        (Some("reproduce"), None, None) => reproduce::run(),
        (Some("portable"), None, None) => portable::run(),
        (Some("offline"), mode, None) => offline::run(mode),
        (Some("session"), mode, None) => offline::session(mode),
        (Some("stack"), None, None) => stack::run(),
        (Some("review"), selection, None) => review::run(selection),
        (Some("frames"), Some(mode), None) => frames::run(mode),
        (Some("transfer"), Some(mode), None) => transfer::run(mode),
        _ => Err(
            "usage: cargo xtask <bootstrap|fast|policy|test|verify|audit|abi|interop|rust-api|kem-interop|signature-interop|document-interop|document [send|receive|recover|roundtrip]|transfer-interop|evidence|sbom [core|tools]|reproduce|portable|stack|offline [transfer|stream|document]|session [receive|durable]|journal [init DIR|status DIR FLOOR|a DIR FLOOR|b DIR FLOOR|sample-a|sample-b]|candidate [check]|review [check|changes]|wire|frames|transfer>"
                .into(),
        ),
    }
}
