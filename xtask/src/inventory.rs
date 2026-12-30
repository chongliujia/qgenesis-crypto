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
    "bitops::hamming_tests::published_bit_flips",
    "tests::sponge::padding_matches_published_bytes",
    "tests::sponge::published_block_counts",
    "tests::sponge::nist_shake256_trace",
    "tests::sponge::trace_rejects_incorrect_inputs",
    "hash::keccak::tests::xkcp_rounds_and_outputs",
    "hash::keccak::tests::all_bit_positions_and_pi_destinations",
    "hash::keccak::tests::published_zero_state_checkpoints",
    "hash::keccak::tests::published_abc_example",
    "hash::keccak::tests::nist_state_transitions",
    "hash::keccak::tests::asymmetric_state_matches_bit_model",
    "hash::sponge::tests::every_tail_matches_bit_padding",
    "hash::sponge::tests::exact_permutation_counts",
    "hash::sponge::tests::nist_full_sponge_trace",
    "hash::sponge::tests::published_digest_and_squeeze_examples",
    "hash::sponge::tests::same_message_different_rate_boundaries",
    "hash::fips202_tests::nist_byte_aligned_answers",
    "hash::fips202_tests::shake_prefixes_and_output_bounds",
    "hash::fips202_tests::abc_domain_separation",
    "poly::tests::canonical_inputs_and_rejection",
    "poly::tests::canonical_sum_and_difference",
    "poly::tests::monomial_wrap_and_dense_bounds",
    "poly::tests::chapter_four_term_embedding",
    "poly::tests::products_match_full_convolution",
    "poly::ntt::tests::basis_and_evaluation_order",
    "poly::ntt::tests::frozen_transforms",
    "poly::ntt::tests::inverse_recovers_canonical_inputs",
    "poly::ntt::tests::quadratic_and_pointwise_products",
    "poly::ntt::tests::products_match_schoolbook",
    "poly::norm::tests::chapter_centered_residues",
    "poly::norm::tests::canonical_coefficients_and_norms",
    "poly::norm::tests::decoded_z_dimensions_and_extremes",
    "poly::norm::tests::strict_z_bounds_in_every_position",
    "hash::sponge::stream_tests::fragmented_cavp_inputs",
    "hash::sponge::stream_tests::every_output_split_matches_abc",
    "hash::sponge::stream_tests::nist_message_bytewise",
    "hash::sponge::stream_tests::empty_calls_preserve_state",
    "hash::sponge::stream_tests::discard_resets_reader",
    "poly::ntt::matrix::tests::parameter_dimensions_and_indices",
    "poly::ntt::matrix::tests::candidate_boundaries",
    "poly::ntt::matrix::tests::draw_limits_and_partial_groups",
    "poly::ntt::matrix::tests::frozen_matrix_entries",
    "poly::mldsa::tests::published_layout_and_coefficients",
    "poly::mldsa::tests::invalid_lengths_and_indices",
    "poly::mldsa::tests::hint_canonical_encoding",
    "poly::mldsa::tests::signed_norm_boundaries",
    "poly::mldsa::tests::pure_message_binding",
    "poly::mlkem::tests::exhaustive_compression",
    "poly::mlkem::tests::field_width_and_length",
    "poly::mlkem::tests::rounding_and_invalid_inputs",
    "poly::mlkem::tests::ciphertext_lengths_and_indices",
    "poly::mlkem::tests::packed_u_v_layout",
    "poly::mlkem::tests::fixed_size_public_patterns",
    "slh::tests::all_public_key_layouts",
    "slh::tests::all_signature_layouts",
    "slh::tests::invalid_lengths_and_layers",
    "slh::tests::chapter_128s_and_128f_offsets",
    "poly::mldsa::verify::acvp::external_pure_answers",
    "poly::mldsa::verify::tests::challenge_draw_boundaries",
    "poly::mldsa::verify::tests::high_bits_and_hints",
    "poly::mldsa::verify::tests::row_encoding",
    "poly::mldsa::verify::tests::transfer_binding",
    "poly::mldsa::verify::tests::invalid_encodings",
    "poly::mldsa::verify::tests::chapter_tc44_first_row",
    "poly::mlkem::key::tests::frozen_pairs_and_bit_changes",
    "poly::mlkem::key::tests::lengths_indices_and_seed",
    "poly::mlkem::key::tests::all_twelve_bit_values",
    "poly::mlkem::key::tests::independent_rows_and_roundtrip",
    "poly::mlkem::key::tests::failed_encoding_preserves_output",
    "tests::secret_contract::complete_requests_deliver_once",
    "tests::secret_contract::invalid_script_stops_before_request",
    "tests::secret_contract::immediate_failure_delivers_nothing",
    "tests::secret_contract::partial_write_delivers_nothing",
    "tests::secret_contract::later_failure_discards_earlier_requests",
    "slh::verify::acvp::external_pure_answers",
    "slh::verify::tests::sha2_fragmented_answers",
    "slh::verify::tests::address_layouts",
    "slh::verify::tests::digest_boundary_bits",
    "slh::verify::tests::chain_digits_and_checksum",
    "slh::verify::tests::chapter_337_path",
    "slh::verify::tests::public_input_changes",
    "slh::verify::tests::exact_input_lengths",
    "poly::ntt::exchange_tests::external_public_exchanges",
    "poly::ntt::exchange_tests::rejects_invalid_keys_before_use",
    "poly::ntt::exchange_tests::independent_ciphertext_encoding",
    "poly::ntt::exchange_tests::invalid_dimensions_preserve_output",
    "tests::transfer_signatures::ml_dsa_modes",
    "tests::transfer_signatures::slh_dsa_modes",
    "tests::transfer_signatures::transaction_binding",
    "hash::interop_tests::all_candidate_answers",
    "hash::interop_tests::rejects_invalid_records",
    "hash::interop_tests::repeated_and_concurrent_calls",
];

const GATES: &[&str] = &[
    "abi::tests::status_precedence",
    "abi::tests::address_limits",
    "abi::tests::overlap_matches_byte_ownership",
    "abi::tests::guarded_writes",
    "evidence::tests::digest_records_are_strict",
    "evidence::tests::bounded_sources",
    "evidence::tests::rejects_changed_vectors",
    "evidence::tests::git_state_and_snapshot",
    "scratch::tests::exclusive_and_removed",
    "interop::tests::frozen_stream_layout",
    "interop::tests::rejects_bad_records",
    "interop::tests::detects_incomplete_or_different_answers",
    "interop::tests::requires_one_matching_test",
    "frames::tests::split_and_coalesced_io",
    "frames::tests::rejects_corruption_and_partial_io",
    "inventory::tests::detects_missing_and_malformed_results",
    "inventory::tests::rejects_ignored_or_filtered_tests",
    "policy::tests::rejects_build_scripts",
    "policy::tests::rejects_dev_dependencies",
    "policy::tests::rejects_missing_lint_inheritance",
    "policy::tests::rejects_modified_vectors",
    "transfer::tests::frozen_transfer_bytes",
    "transfer::tests::commit_once_then_duplicate",
    "transfer::tests::rejects_wrong_stream",
    "transfer::tests::rejected_updates_preserve_state",
    "wire::tests::signature_and_header_budgets",
    "wire::tests::record_and_segment_boundaries",
    "wire::tests::rejects_invalid_arguments",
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
