# QGenesis Crypto engineering rules

These instructions apply to the entire repository. E3 is the assurance target.
The current library contains only internal arithmetic and bit operations on
non-sensitive inputs. It has no production cryptographic primitives, independent
security approval, or release authorization.

## Before editing

1. Inspect the working tree and preserve unrelated changes. Identify the task,
   affected paths, public APIs, risks, and acceptance criteria.
2. Read [SECURITY.md](SECURITY.md), the relevant specification in `specs/`, and
   the applicable decisions in `docs/adr/`. For `math`, start with
   [M01–M04](specs/001-modular-arithmetic.md). For `bitops`, read
   [B01–B08](specs/002-bit-operations.md).
3. Define input domains, outputs, invariants, failure behavior, and resource
   limits before implementation. Classify inputs and intermediate values by sensitivity.
4. Follow the author's chapter sequence and the repository's API contracts.
   If either conflicts with an applicable standard, document and resolve the
   discrepancy before implementing the affected behavior.

## Respect the workspace boundary

- Keep one Rust 2024 `no_std` library with no normal, build, or dev dependencies
  and no optional features. Keep the core tests dependency-free.
  Follow [ADR 0001](docs/adr/0001-workspace.md) when evaluating a crate split.
- Keep `math` and `bitops` private and do not re-export their contents. Reserve
  public APIs for reviewed cryptographic primitives per [ADR 0002](docs/adr/0002-internal-modules.md).
- Keep `src/` free of heap allocation, I/O, logging, async runtimes, and FFI.
  Preserve `#![forbid(unsafe_code)]` and workspace lint inheritance.
- Write tests and gate logic in Rust. Use frozen vectors and dissimilar reference
  calculations. Keep host tooling in the independent `xtask/` workspace with its
  own lockfile. Only the pinned JSON and TOML parsers are direct tool dependencies.
  See [ADR 0003](docs/adr/0003-rust-verification.md).
- Keep visibility minimal. Document public input ranges, failure cases, resource
  bounds, security assumptions, and an executable example. Flag breaking changes
  and describe migration in the relevant specification.

## Implement the contract

- Validate untrusted inputs at the boundary. Encode established invariants in
  types where practical. Return the specified `Option` or `Result` on failure.
  Never turn invalid input into a panic, a fabricated value, or silent success.
- Justify intermediate widths, reductions, shifts, indexing, and narrowing
  conversions. Preserve behavior across debug and release builds. Use wrapping
  arithmetic only where the specification requires it.
- Review copies, clones, and shared ownership. For performance changes, compare
  against a measured baseline on the same workload, hardware, and build settings.

## Protect cryptographic boundaries

- Never pass secrets to `math` or `bitops`. Neither has a constant-time guarantee.
  Use synthetic fixtures or published test vectors. Keep real keys and credentials
  out of source, prompts, logs, CI, and reports.
- Before adding a standard primitive, record the exact standard, revision,
  applicable errata, parameter sets, encodings, and failure semantics. Record
  the source and digest of independent vectors and map them to requirements.
- Before implementing a secret-handling path, use [ADR 0004](docs/adr/0004-secret-handling.md)
  to document the threat model, secret types, lifetimes, randomness interface,
  and side-channel verification plan in the primitive's specification. Require
  independent review of those boundaries and their evidence. Do not claim
  constant time, certification, or production readiness from functional tests.

## Preserve acceptance criteria

- Add regression tests for changed behavior. Derive expected results from the
  specification, known answers, or an independent model. Include valid, invalid,
  and boundary cases. Distinguish compilation failures from failed assertions.
- Preserve the provenance and checksums of [reference vectors](tests/vectors/README.md).
  Never regenerate them from the implementation under test. Register required
  tests and gate checks in `xtask/src/inventory.rs`.
- Flag changes to existing assertions, reference data, required test lists,
  specifications, manifests, lockfiles, toolchain pins, lint settings, verification
  scripts, CI, and performance baselines for review. Review changes to acceptance
  criteria separately from the implementation they evaluate.
- Never weaken an assertion, skip a test, suppress a lint, or change a build
  configuration to hide a failure. When changing a check, supply a negative test
  that demonstrates it rejects the intended violation.
- Document any policy exception with its scope, rationale, risk, compensating
  controls, approver, expiry, and conditions for revalidation.

## Verify and report

Run commands from the repository root. See [README.md](README.md) for prerequisites.

| When | Command | Coverage |
| --- | --- | --- |
| Tools missing or pins changed | `cargo xtask bootstrap` | Fetch locked tool dependencies, check archive digests and install local tools |
| During development | `cargo xtask fast` | Check all core targets and features |
| Before handoff | `cargo xtask verify` | Check policy, vector digests, gate tests, formatting, Clippy, core tests in debug and release, documentation and doctests |
| Before merge | `cargo xtask audit` | Update RustSec over the network, check both workspaces and record the advisory revision |

Report the commit or working-tree diff, tool versions, commands, exit statuses,
evidence, remaining risks, and required reviews. Mark unexecuted checks `NOT RUN`
and explain why. Report failed or incomplete checks explicitly. Local checks and
PR-controlled workflows cannot grant independent approval. Do not self-approve,
merge, or publish.
