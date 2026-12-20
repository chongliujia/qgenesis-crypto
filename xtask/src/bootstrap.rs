//! Install pinned, project-local verification tools on Linux x86_64.

use crate::{Result, capture, run};
use std::{fs, path::Path, process::Command};

struct Tool {
    repository: &'static str,
    tag: &'static str,
    archive: &'static str,
    member: &'static str,
    sha256: &'static str,
}

const TOOLS: &[Tool] = &[
    Tool {
        repository: "nextest-rs/nextest",
        tag: "cargo-nextest-0.9.154",
        archive: "cargo-nextest-0.9.154-x86_64-unknown-linux-musl.tar.gz",
        member: "cargo-nextest",
        sha256: "20e8811cceb5e48aadaec635b5f8429933d358ab701891f2eebb31a8e1c080a1",
    },
    Tool {
        repository: "EmbarkStudios/cargo-deny",
        tag: "0.22.3",
        archive: "cargo-deny-0.22.3-x86_64-unknown-linux-musl.tar.gz",
        member: "cargo-deny-0.22.3-x86_64-unknown-linux-musl/cargo-deny",
        sha256: "f035cdae94653ba549241b4ef9e442b35649e9f7f5c1ee462381571763a9ff8c",
    },
];

fn verify(path: &Path, digest: &str) -> Result<()> {
    let output = capture(Command::new("sha256sum").arg(path))?;
    if output.split_whitespace().next() != Some(digest) {
        return Err(format!("SHA-256 mismatch: {}", path.display()).into());
    }
    Ok(())
}

pub fn install() -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    if !cfg!(all(target_os = "linux", target_arch = "x86_64")) {
        return Err("pinned tool archives require Linux x86_64".into());
    }
    // Populate even target-specific lockfile entries before offline checks.
    run(Command::new("cargo").args(["fetch", "--locked", "--manifest-path", "xtask/Cargo.toml"]))?;
    let cache = Path::new("target/tool-downloads");
    let bin = Path::new("target/tools");
    fs::create_dir_all(cache)?;
    fs::create_dir_all(bin)?;
    for tool in TOOLS {
        let archive = cache.join(tool.archive);
        if !archive.try_exists()? {
            let url = format!(
                "https://github.com/{}/releases/download/{}/{}",
                tool.repository, tool.tag, tool.archive
            );
            let part = archive.with_extension("part");
            run(Command::new("curl")
                .args([
                    "--proto",
                    "=https",
                    "--fail",
                    "--silent",
                    "--show-error",
                    "--location",
                    "--retry",
                    "2",
                    "--max-time",
                    "120",
                    "--output",
                ])
                .arg(&part)
                .arg(url))?;
            verify(&part, tool.sha256)?;
            fs::rename(part, &archive)?;
        } else {
            verify(&archive, tool.sha256)?;
        }
        let destination = bin.join(Path::new(tool.member).file_name().ok_or("empty member")?);
        let temporary = destination.with_extension("tmp");
        let file = fs::File::create(&temporary)?;
        run(Command::new("tar")
            .arg("-xOzf")
            .arg(&archive)
            .arg(tool.member)
            .stdout(file))?;
        fs::set_permissions(&temporary, fs::Permissions::from_mode(0o755))?;
        fs::rename(&temporary, &destination)?;
        eprintln!("Verified and installed {}", destination.display());
    }
    Ok(())
}
