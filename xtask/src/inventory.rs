//! Fail closed if nextest cannot find or schedule the required tests.

use crate::{Result, capture, run};
use serde_json::Value;
use std::{collections::BTreeSet, process::Command};

const CORE: &[&str] = &[
    "tests::math::invalid_moduli_are_rejected",
    "tests::math::modulus_one_has_only_zero",
    "tests::math::addition_reduces_the_full_sum",
    "tests::math::signed_remainders_are_canonical",
    "tests::math::small_domain_respects_congruence_and_range",
    "tests::differential::modular_vectors",
    "tests::differential::mask_vectors",
    "tests::bitops::all_indices_round_trip",
    "tests::bitops::invalid_indices_are_rejected_without_truncation",
    "tests::bitops::masks_partition_the_word",
    "bitops::hamming_tests::all_byte_pairs_match_bit_comparison",
    "bitops::hamming_tests::distances_accumulate_across_bytes",
    "bitops::hamming_tests::unequal_lengths_are_rejected",
    "bitops::hamming_tests::length_limit_prevents_overflow",
    "bitops::hamming_tests::chapter_digest_example",
];

const GATES: &[&str] = &[
    "inventory::tests::detects_missing_and_malformed_results",
    "inventory::tests::rejects_ignored_or_filtered_tests",
    "policy::tests::rejects_build_scripts",
    "policy::tests::rejects_dev_dependencies",
    "policy::tests::rejects_missing_lint_inheritance",
];

fn check(report: &Value, expected_suite: &str, required: &[&str]) -> Result<()> {
    let suites = report
        .get("rust-suites")
        .and_then(Value::as_object)
        .ok_or("missing test suites")?;
    let mut missing: BTreeSet<_> = required.iter().copied().collect();
    for (suite, data) in suites {
        if data.get("status").and_then(Value::as_str) != Some("listed") {
            return Err(format!("unlisted suite: {suite}").into());
        }
        let tests = data
            .get("testcases")
            .and_then(Value::as_object)
            .ok_or("missing test cases")?;
        for (name, test) in tests {
            if test.get("ignored").and_then(Value::as_bool) != Some(false)
                || test.pointer("/filter-match/status").and_then(Value::as_str) != Some("matches")
            {
                return Err(format!("skipped test: {suite}::{name}").into());
            }
            if suite == expected_suite {
                missing.remove(name.as_str());
            }
        }
    }
    if !missing.is_empty() {
        return Err(format!("missing tests: {missing:?}").into());
    }
    Ok(())
}

fn run_suite(manifest: &str, suite: &str, required: &[&str], release: bool) -> Result<()> {
    let nextest = |action| {
        let mut cmd = Command::new("target/tools/cargo-nextest");
        cmd.args([
            "nextest",
            action,
            "--manifest-path",
            manifest,
            "--workspace",
            "--frozen",
            "--all-features",
        ]);
        if release {
            cmd.arg("--release");
        }
        cmd
    };
    let list = capture(nextest("list").args(["--message-format", "json"]))?;
    check(&serde_json::from_str(&list)?, suite, required)?;
    run(nextest("run").args(["--no-tests", "fail"]))
}

pub fn gates() -> Result<()> {
    run_suite(
        "xtask/Cargo.toml",
        "qgenesis-xtask::bin/qgenesis-xtask",
        GATES,
        false,
    )
}

pub fn test() -> Result<()> {
    run_suite("Cargo.toml", "qgenesis-crypto", CORE, false)?;
    run_suite("Cargo.toml", "qgenesis-crypto", CORE, true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn report(ignored: bool, status: &str) -> Value {
        json!({"rust-suites": {"qgenesis-crypto": {
            "status": "listed",
            "testcases": {"required": {"ignored": ignored, "filter-match": {"status": status}}}
        }}})
    }

    #[test]
    fn detects_missing_and_malformed_results() {
        let valid = report(false, "matches");
        assert!(check(&valid, "qgenesis-crypto", &["required"]).is_ok());
        assert!(check(&valid, "wrong-suite", &["required"]).is_err());
        assert!(check(&valid, "qgenesis-crypto", &["absent"]).is_err());
        assert!(check(&json!({}), "qgenesis-crypto", &["required"]).is_err());
    }

    #[test]
    fn rejects_ignored_or_filtered_tests() {
        assert!(check(&report(true, "matches"), "qgenesis-crypto", &["required"]).is_err());
        assert!(check(&report(false, "mismatch"), "qgenesis-crypto", &["required"]).is_err());
    }
}
