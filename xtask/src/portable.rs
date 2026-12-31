//! Compile the no_std library and run the core inventory at another width (P87).

use crate::{Result, capture, evidence, inventory::CORE, reproduce, review, scratch::Scratch};
use serde_json::{Value, json};
use std::{
    collections::BTreeSet,
    fs::File,
    io::{self, Read, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

const ARM: &str = "thumbv7em-none-eabi";
const WASI: &str = "wasm32-wasip1";

// These require threads, a file store, child processes, or panic unwinding.
// Run all of them in the native pass. New tests default to both executions.
const HOST: &[&str] = &[
    "tests::transfer_history_cases::session::durable::store::persistent_command",
    "tests::transfer_history_cases::session::durable::store::minimum_checkpoint",
    "tests::transfer_history_cases::session::durable::store::store_layout",
    "tests::transfer_history_cases::session::durable::store::exact_batch",
    "tests::transfer_history_cases::session::durable::persisted_pipe",
    "tests::transfer_history_cases::session::durable::harness::worker_replies",
    "tests::transfer_history_cases::session::durable::cases::crash_and_retry",
    "tests::transfer_history_cases::session::durable::cases::rejected_batches_preserve_history",
    "tests::transfer_history_cases::session::durable::cases::corruption_no_fallback",
    "tests::transfer_history_cases::session::durable::cases::contenders_reload",
    "hash::interop_tests::repeated_and_concurrent_calls",
    "poly::mlkem::recipient::sync::commit::competing_writers_preserve_winner",
    "poly::mlkem::recipient::sync::commit::interrupted_commit_reopens_trusted_snapshot",
    "poly::mlkem::recipient::sync::commit::process::invalid_seal_never_selects_a_copy",
    "poly::mlkem::recipient::sync::commit::process::pair::one_record_selects_both_files",
    "poly::mlkem::recipient::sync::commit::process::restart_after_killed_writer",
    "poly::mlkem::recipient::sync::commit::process::writers::competing_processes_preserve_winner",
    "poly::mlkem::recipient::sync::commit::readback_mismatch_rejects_commit",
    "poly::mlkem::recipient::sync::recovery::damaged_commit_never_falls_back",
    "poly::mlkem::recipient::sync::recovery::interrupted_revocation_uses_committed_seal",
    "requests::readiness::tests::unwind_consumes_reservation",
    "tests::document_store::damaged_or_withdrawn_files",
    "tests::document_store::restart_and_contending_writers",
    "tests::ledger_restart::pair_commit_and_restart",
    "tests::ledger_restart::durable::coordinator_exit_and_retry",
    "tests::ledger_restart::durable::invalid_selection_never_falls_back",
    "tests::ledger_restart::durable::writers::contenders_reload_committed_pair",
    "tests::stack_budget::requested_thread_stack",
    "tests::request_lifecycle::unwind_after_partial_second_field",
    "tests::verified_transfer::recovery::process::restart_and_serialized_writers",
    "tests::verifier_restart::refresh_after_readback",
];

// WASI Preview 1 adapter only. Rust selects and accounts for every test.
const LAUNCH: &str = r#"
const {WASI} = require('node:wasi');
const {readFileSync} = require('node:fs');
const [file, ...args] = process.argv.slice(1);
const wasi = new WASI({version:'preview1', args:['core-tests', ...args], env:{}, preopens:{}, returnOnExit:true});
const moduleBytes = new WebAssembly.Module(readFileSync(file));
const instance = new WebAssembly.Instance(moduleBytes, wasi.getImportObject());
process.exitCode = wasi.start(instance);
"#;

fn require_cfg(target: &str, cfg: &str, fields: &[&str]) -> Result<()> {
    for &field in fields {
        if !cfg.lines().any(|line| line == field) {
            return Err(format!("{target} lacks {field}").into());
        }
    }
    Ok(())
}

fn configured(target: &str, fields: &[&str]) -> Result<()> {
    let cfg = capture(Command::new("rustc").args(["--print", "cfg", "--target", target]))?;
    require_cfg(target, &cfg, fields)
}

fn cargo(root: &Path, task: &str) -> Command {
    let mut cmd = Command::new("cargo");
    cmd.args([task, "--frozen", "--lib", "--release"])
        .env("CARGO_HOME", root.join("home"))
        .env("CARGO_TARGET_DIR", root.join("target"))
        .env("CARGO_BUILD_BUILD_DIR", root.join("intermediate"))
        .env("RUSTC", "rustc")
        .env("CARGO_ENCODED_RUSTFLAGS", "-Dwarnings");
    cmd
}

fn header(file: &Path, expected: &[u8; 8]) -> Result<()> {
    let len = evidence::file_size(file)?;
    let mut magic = [0; 8];
    File::open(file)?.read_exact(&mut magic)?;
    if len <= 8 || &magic != expected {
        return Err("invalid portable build artifact".into());
    }
    Ok(())
}

fn executable(messages: &str, dir: &Path) -> Result<PathBuf> {
    let mut file = None;
    let mut done = false;
    for line in messages.lines() {
        let msg: Value = serde_json::from_str(line)?;
        match msg.get("reason").and_then(Value::as_str) {
            Some("compiler-artifact")
                if !done
                    && file.is_none()
                    && msg.pointer("/target/name").and_then(Value::as_str)
                        == Some("qgenesis_crypto")
                    && msg.pointer("/target/kind") == Some(&json!(["lib"]))
                    && msg.pointer("/profile/test").and_then(Value::as_bool) == Some(true) =>
            {
                let path = Path::new(
                    msg.get("executable")
                        .and_then(Value::as_str)
                        .ok_or("missing WASI test path")?,
                );
                let relative = path.strip_prefix(dir)?;
                if !relative
                    .components()
                    .all(|c| matches!(c, std::path::Component::Normal(_)))
                    || path.extension().is_none_or(|ext| ext != "wasm")
                {
                    return Err("unexpected WASI test path".into());
                }
                file = Some(path.to_owned());
            }
            Some("build-finished")
                if !done
                    && file.is_some()
                    && msg.get("success").and_then(Value::as_bool) == Some(true) =>
            {
                done = true
            }
            _ => return Err(format!("unexpected Cargo message: {line}").into()),
        }
    }
    file.filter(|_| done)
        .ok_or_else(|| "incomplete WASI build".into())
}

fn wasi(file: &Path) -> Command {
    let mut cmd = Command::new("node");
    cmd.env_remove("NODE_OPTIONS")
        .args(["--input-type=commonjs", "-e", LAUNCH, "--"])
        .arg(file);
    cmd
}

fn names<'a>(all: &'a [&str], host: &[&str]) -> Result<BTreeSet<&'a str>> {
    let mut names: BTreeSet<_> = all.iter().copied().collect();
    if names.len() != all.len() || !host.iter().all(|name| names.remove(*name)) || names.is_empty()
    {
        return Err("invalid core or host inventory".into());
    }
    Ok(names)
}

fn listed(text: &str, expected: &BTreeSet<&str>) -> Result<()> {
    let mut missing = expected.clone();
    let mut lines = text.lines().filter(|line| !line.is_empty());
    for _ in 0..expected.len() {
        let test = lines
            .next()
            .and_then(|line| line.strip_suffix(": test"))
            .ok_or("incomplete test list")?;
        if !missing.remove(test) {
            return Err(format!("unexpected or duplicate test: {test}").into());
        }
    }
    let total = format!("{} tests, 0 benchmarks", expected.len());
    if lines.next() != Some(total.as_str()) || lines.next().is_some() {
        return Err("wrong test list summary".into());
    }
    Ok(())
}

pub(super) fn passed(text: &str, expected: &BTreeSet<&str>, filtered: usize) -> Result<()> {
    let mut lines = text.lines().filter(|line| !line.is_empty());
    let count = expected.len();
    let noun = if count == 1 { "test" } else { "tests" };
    if lines.next() != Some(format!("running {count} {noun}").as_str()) {
        return Err("wrong number of tests started".into());
    }
    let mut missing = expected.clone();
    for _ in 0..count {
        let name = lines
            .next()
            .and_then(|line| line.strip_prefix("test ")?.strip_suffix(" ... ok"))
            .ok_or("missing passing test result")?;
        if !missing.remove(name) {
            return Err(format!("unexpected or duplicate test result: {name}").into());
        }
    }
    let total = format!(
        "test result: ok. {count} passed; 0 failed; 0 ignored; 0 measured; {filtered} filtered out; finished in "
    );
    if !lines.next().is_some_and(|s| s.starts_with(&total)) || lines.next().is_some() {
        return Err("wrong test result summary".into());
    }
    Ok(())
}

// Keep assertion failures visible without mixing test output into the report.
fn results(command: &mut Command, stage: &str) -> Result<String> {
    let output = command.stderr(Stdio::inherit()).output()?;
    if !output.status.success() {
        io::stderr().lock().write_all(&output.stdout)?;
        return Err(format!("{stage} failed with {}", output.status).into());
    }
    Ok(String::from_utf8(output.stdout)?)
}

fn bare_metal(root: &Path, dir: &Path, target: &str) -> Result<Value> {
    let arm_dir = dir.join("target").join(target).join("release");
    let remap = evidence::remap(root)?;
    crate::run(
        cargo(dir, "build")
            .current_dir(root)
            .env("CARGO_ENCODED_RUSTFLAGS", format!("-Dwarnings\x1f{remap}"))
            .args(["--target", target]),
    )?;
    header(&arm_dir.join(evidence::LIB), b"!<arch>\n")?;
    evidence::artifact(&arm_dir)
}

const HOST_WIDTH: &str = r#"target_pointer_width="64""#;
const CROSS_WIDTH: &str = r#"target_pointer_width="32""#;

pub(crate) fn run() -> Result<()> {
    let all = names(CORE, &[])?;
    let portable = names(CORE, HOST)?;
    let root = std::env::current_dir()?;
    let manifest = review::snapshot(&root)?;
    let (host, _) = evidence::configuration(&root)?;
    configured(&host, &[HOST_WIDTH])?;
    configured(
        ARM,
        &[CROSS_WIDTH, r#"target_arch="arm""#, r#"target_os="none""#],
    )?;
    configured(
        WASI,
        &[
            CROSS_WIDTH,
            r#"target_arch="wasm32""#,
            r#"target_os="wasi""#,
        ],
    )?;
    let (arm, digest) = reproduce::compare_builds(ARM, &manifest, bare_metal)?;
    let scratch = Scratch::new()?;
    let dir = scratch.path();
    let args = ["--color", "never", "--test-threads=1", "--format", "pretty"];
    let native = results(
        cargo(dir, "test")
            .args(["--target", &host, "--"])
            .args(args),
        "native core tests",
    )?;
    passed(&native, &all, 0)?;
    let messages = results(
        cargo(dir, "test").args(["--target", WASI, "--no-run", "--message-format=json"]),
        "WASI compilation",
    )?;
    let file = executable(&messages, dir)?;
    if file.canonicalize()? != file {
        return Err("unexpected WASI artifact location".into());
    }
    header(&file, b"\0asm\x01\0\0\0")?;
    let list = capture(wasi(&file).args(["--list", "--color", "never"]))?;
    listed(&list, &all)?;
    let result = results(
        wasi(&file).args(args).arg("--exact").args(&portable),
        "WASI core tests",
    )?;
    passed(&result, &portable, HOST.len())?;
    if review::snapshot(&root)? != manifest {
        return Err("portable test inputs changed during execution".into());
    }
    let report = json!({
        "schema":"qgenesis.portable.v1",
        "review_sha256":digest,
        "build_only":{"target":ARM,"artifact":arm,"builds":2},
        "native":{"target":host,"passed":all.len(),"host_only":HOST.len()},
        "wasi":{"target":WASI,"passed":portable.len()},
    });
    let mut out = io::stdout().lock();
    writeln!(out, "{report}")?;
    out.flush()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn source_prefix_is_one_flag() -> Result<()> {
        require_cfg("host", r#"target_pointer_width="64""#, &[HOST_WIDTH])?;
        assert!(require_cfg("host", r#"target_pointer_width="32""#, &[HOST_WIDTH]).is_err());
        assert!(require_cfg(ARM, r#"target_pointer_width="64""#, &[CROSS_WIDTH]).is_err());
        assert!(require_cfg(WASI, CROSS_WIDTH, &[CROSS_WIDTH, r#"target_os="wasi""#]).is_err());
        assert_eq!(
            evidence::remap(Path::new("/first copy"))?,
            "--remap-path-prefix=/first copy=/qgenesis"
        );
        for invalid in ["/x=y", "/x\x1f--flag"] {
            assert!(evidence::remap(Path::new(invalid)).is_err());
        }
        Ok(())
    }

    #[test]
    fn complete_inventory() -> Result<()> {
        let all = names(CORE, &[])?;
        let wasm = names(CORE, HOST)?;
        assert_eq!(HOST.len(), 31);
        assert!(wasm.contains("tests::stack_budget::verification_state_limits"));
        assert!(!wasm.contains("tests::stack_budget::requested_thread_stack"));
        assert!(
            !wasm
                .iter()
                .any(|s| s.starts_with("tests::ledger_restart::"))
        );
        assert!(all.contains("tests::ledger_restart::pair_commit_and_restart"));
        assert!(!wasm.contains("tests::ledger_restart::pair_commit_and_restart"));
        assert_eq!(
            wasm.iter()
                .filter(|name| name.starts_with("tests::rotated_ledger::"))
                .count(),
            4
        );
        assert!(all.contains("tests::verifier_restart::refresh_after_readback"));
        assert!(!wasm.contains("tests::verifier_restart::refresh_after_readback"));
        assert_eq!(
            wasm.iter()
                .filter(|name| name.starts_with("verification::registry::"))
                .count(),
            34
        );
        assert_eq!(
            wasm.iter()
                .filter(|name| name.starts_with("verification::registry::attached::"))
                .count(),
            10
        );
        for (group, total, portable) in [
            ("verification::registry::attached::tests::prefix::", 4, 4),
            ("tests::transfer_history_cases::session::", 18, 8),
            ("tests::transfer_history_cases::session::journal::", 3, 3),
            ("tests::transfer_history_cases::session::durable::", 10, 0),
            (
                "tests::transfer_history_cases::session::durable::store::",
                4,
                0,
            ),
        ] {
            assert_eq!(
                all.iter().filter(|name| name.starts_with(group)).count(),
                total
            );
            assert_eq!(
                wasm.iter().filter(|name| name.starts_with(group)).count(),
                portable
            );
        }
        assert!(wasm.contains("tests::transfer_history_cases::fragmented::five_frames"));
        assert_eq!(all.len(), wasm.len() + HOST.len());
        for name in [
            "target_width_and_workspace",
            "wide_document_lengths",
            "public_request_budgets",
        ] {
            assert!(wasm.contains(format!("tests::portable::{name}").as_str()));
        }
        assert!(names(&["a", "a"], &[]).is_err());
        assert!(names(&["a", "b"], &["a", "a"]).is_err());
        assert!(names(&["a"], &["b"]).is_err());
        assert!(names(&["a"], &["a"]).is_err());
        let set = names(&["a", "b"], &[])?;
        let text = "b: test\na: test\n\n2 tests, 0 benchmarks\n";
        listed(text, &set)?;
        for bad in [
            text.replace("b: test", "a: test"),
            text.replace("b: test", ""),
            text.replace("b: test", "b: bench"),
            text.replace("2 tests", "1 test"),
            format!("{text}extra: test"),
        ] {
            assert!(listed(&bad, &set).is_err());
        }
        Ok(())
    }

    #[test]
    fn every_result_required() -> Result<()> {
        let set = names(&["a", "b"], &[])?;
        let text = "running 2 tests\ntest b ... ok\ntest a ... ok\n\ntest result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 1 filtered out; finished in 0.01s\n";
        passed(text, &set, 1)?;
        assert!(passed(text, &set, 0).is_err());
        for bad in [
            text.replace("test b", "test a"),
            text.replace("test b", "test c"),
            text.replace("a ... ok", "a ... ignored"),
            text.replace("test b ... ok", ""),
            text.replace("0 failed", "1 failed"),
            text.replace("running 2", "running 3"),
            format!("{text}test b ... ok"),
        ] {
            assert!(passed(&bad, &set, 1).is_err());
        }
        Ok(())
    }

    #[test]
    fn only_one_wasi_artifact() -> Result<()> {
        let dir = Path::new("/tmp/build");
        let artifact = json!({"reason":"compiler-artifact","target":{"name":"qgenesis_crypto","kind":["lib"]},"profile":{"test":true},"executable":"/tmp/build/core.wasm"});
        let end = json!({"reason":"build-finished","success":true});
        let ok = format!("{artifact}\n{end}\n");
        assert_eq!(executable(&ok, dir)?, dir.join("core.wasm"));
        for bad in [
            format!("{end}"),
            format!("{artifact}"),
            format!("{artifact}\n{ok}"),
            format!("{ok}{end}"),
            ok.replace("true", "false"),
            ok.replace("core.wasm", "../core.wasm"),
            ok.replace("/build/", "/other/"),
            ok.replace("wasm", "rlib"),
            ok.replace("qgenesis_crypto", "other"),
        ] {
            assert!(executable(&bad, dir).is_err());
        }
        let tmp = Scratch::new()?;
        let file = tmp.path().join("sample");
        let magic = b"!<arch>\n";
        for data in [b"" as &[u8], magic, b"not-an-archive"] {
            std::fs::write(&file, data)?;
            assert!(header(&file, magic).is_err());
        }
        std::fs::write(&file, b"!<arch>\nx")?;
        header(&file, magic)?;
        assert_eq!(evidence::file_size(&file)?, 9);
        File::create(&file)?.set_len(32 * 1024 * 1024 + 1)?;
        assert!(header(&file, magic).is_err());
        Ok(())
    }
}
