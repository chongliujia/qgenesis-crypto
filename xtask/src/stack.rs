//! S100. Verify public signatures in workers with a fixed stack request.

use crate::{
    Result, evidence, host_tests::build, inventory::CORE, portable, review, scratch::Scratch,
};
use serde_json::json;
use std::{
    collections::BTreeSet,
    fs,
    io::{self, Write},
    path::Path,
    process::Command,
};

const TESTS: [&str; 2] = [
    "tests::stack_budget::verification_state_limits",
    "tests::stack_budget::requested_thread_stack",
];

fn sizes(line: &str) -> Result<[usize; 3]> {
    let mut fields = line
        .strip_prefix("S100 524288 15 ")
        .and_then(|s| s.strip_suffix('\n'))
        .ok_or("unexpected stack request, count or report")?
        .split(' ');
    let mut number = || -> Result<usize> {
        let field = fields.next().ok_or("missing state size")?;
        let n: usize = field.parse()?;
        if n.to_string() != field {
            return Err("noncanonical state size".into());
        }
        Ok(n)
    };
    let [ml, slh, doc] = [number()?, number()?, number()?];
    if fields.next().is_some()
        || !(200..=512).contains(&ml)
        || !(200..=512).contains(&slh)
        || !(400..=1024).contains(&doc)
        || doc < ml.max(slh) + 200
    {
        return Err("unexpected state sizes".into());
    }
    Ok([ml, slh, doc])
}

pub(super) fn execute(file: &Path) -> Result<[usize; 3]> {
    let expected = BTreeSet::from(TESTS);
    if expected.len() != TESTS.len() || !expected.iter().all(|name| CORE.contains(name)) {
        return Err("missing or duplicate stack test registration".into());
    }
    let output = Command::new(file)
        .args([
            "--color",
            "never",
            "--test-threads=1",
            "--format",
            "pretty",
            "--exact",
        ])
        .args(TESTS)
        .env("QGENESIS_STACK_REPORT", "1")
        .output()?;
    if !output.status.success() {
        let mut log = io::stderr().lock();
        log.write_all(&output.stderr)?;
        log.write_all(&output.stdout)?;
        return Err(format!("stack test execution failed: {}", output.status).into());
    }
    portable::passed(
        std::str::from_utf8(&output.stdout)?,
        &expected,
        CORE.len() - TESTS.len(),
    )?;
    sizes(std::str::from_utf8(&output.stderr)?)
}

pub(crate) fn run() -> Result<()> {
    let root = std::env::current_dir()?;
    let manifest = review::snapshot(&root)?;
    let scratch = Scratch::new()?;
    let dir = scratch.path();
    let (host, config) = evidence::configuration(&root)?;
    let file = build(&root, dir, &host)?;
    let [ml, slh, doc] = execute(&file)?;
    if review::snapshot(&root)? != manifest {
        return Err("review inputs changed during stack test".into());
    }
    fs::write(dir.join("review.json"), manifest)?;
    let hash = evidence::hashes(dir, &["review.json"])?
        .remove("review.json")
        .ok_or("missing manifest digest")?;
    let report = json!({
        "schema":"qgenesis.stack.v1",
        "build":config,
        "review_sha256":hash,
        "requested_thread_stack_bytes":524288,
        "peak_stack_bytes":null,
        "state_bytes":{"ml_dsa":ml,"slh_dsa":slh,"document":doc},
        "parameter_sets":{"ml_dsa":3,"slh_dsa_sha2":6,"slh_dsa_shake":6},
        "checks":{"accepted_after_readback":15,"changed_body_rejected":15,"short_signature_rejected":15}
    });
    let mut out = io::stdout().lock();
    writeln!(out, "{report}")?;
    out.flush()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::host_tests::executable;

    #[test]
    fn only_optimized_host_tests() -> Result<()> {
        let release = Path::new("/scratch/host/release");
        let path = release.join("out/test");
        let artifact = json!({
            "reason":"compiler-artifact","features":[],"fresh":false,
            "target":{"kind":["lib"],"name":"qgenesis_crypto"},
            "profile":{"test":true,"opt_level":"3","debug_assertions":false,"overflow_checks":true},
            "executable":path,"filenames":[path]
        });
        let end = json!({"reason":"build-finished","success":true});
        let ok = format!("{artifact}\n{end}\n");
        assert_eq!(executable(&ok, release)?, path);
        for bad in [
            format!("{artifact}\n"),
            format!("{end}\n{artifact}\n"),
            format!("{artifact}\n{ok}"),
            format!("{ok}{end}\n"),
            ok.replace("host", "other"),
            ok.replace("/out/test", "/../test"),
            ok.replace("qgenesis_crypto", "other"),
            ok.replace("\"3\"", "\"0\""),
            ok.replace("\"test\":true", "\"test\":false"),
            ok.replace("\"fresh\":false", "\"fresh\":true"),
            ok.replace("\"success\":true", "\"success\":false"),
            ok.replace("\"debug_assertions\":false", "\"debug_assertions\":true"),
            ok.replace("\"overflow_checks\":true", "\"overflow_checks\":false"),
        ] {
            assert!(executable(&bad, release).is_err());
        }
        Ok(())
    }

    #[test]
    fn stack_report_bounds() -> Result<()> {
        let lo = "S100 524288 15 200 200 400\n";
        let hi = "S100 524288 15 512 512 1024\n";
        assert_eq!(sizes(lo)?, [200, 200, 400]);
        assert_eq!(sizes(hi)?, [512, 512, 1024]);
        for bad in [
            lo.replace("524288", "524287"),
            lo.replace("524288", "524289"),
            lo.replace("15 ", "14 "),
            lo.replace("15 ", "16 "),
            lo.replace("200 200", "199 200"),
            lo.replace("200 200", "200 199"),
            lo.replace("400", "399"),
            lo.replace("400", "0400"),
            lo.replace("400", "+400"),
            hi.replace("512 512", "513 512"),
            hi.replace("512 512", "512 513"),
            hi.replace("1024", "1025"),
            hi.replace("1024", "711"),
            lo.replace(" 400", ""),
            lo.replace("400", "400 0"),
            lo.trim_end().to_owned(),
            format!("{lo}{lo}"),
        ] {
            assert!(sizes(&bad).is_err());
        }
        Ok(())
    }
}
