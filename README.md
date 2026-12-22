<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/brand/v3/mark-on-dark.svg">
    <img src="docs/brand/v3/mark-on-light.svg" width="216" height="144" alt="QG monogram with nine lattice points and an orbit">
  </picture>
</p>

<h1 align="center">QGenesis Crypto</h1>

QGenesis Crypto is a Rust library in early development for post-quantum key
encapsulation and digital signatures. The core uses Rust 2024 Edition and `no_std`,
forbids unsafe code, and has no third-party dependencies.

> [!WARNING]
> **Do not use this project with real keys, secrets, or assets.**
> The library currently has no public API or production cryptographic primitives.
> Independent security review and release approval are pending.

## Getting started

Install [rustup](https://rustup.rs/) and a system linker. From the repository
root, run the core tests with the [pinned Rust 1.100.1 toolchain](rust-toolchain.toml).

```sh
rustup show active-toolchain
cargo test --frozen
```

To reproduce the Chapter 003 example, run `cargo test --frozen hamming_tests`.
The messages `abc` and `abb` differ by one bit. Their precomputed SHA3-256
digests differ by 135 bits. The tests compare the [stored bytes](tests/internal/hamming.rs)
and check all 65,536 single-byte pairs against a separate bit-by-bit calculation.
They require no local hash implementation or OpenSSL installation.

## Implementation status

All current operations accept **non-sensitive inputs only**. The linked chapter
articles and internal specifications are in Chinese.

| Chapter | Internal module | Implemented behavior |
| --- | --- | --- |
| [001 §6.3](https://chongliujia.github.io/posts/qgenesis-crypto-chapter-001/) | `math` | [Checked modular addition and canonical remainders](specs/001-modular-arithmetic.md) |
| [002 §4](https://chongliujia.github.io/posts/qgenesis-crypto-chapter-002/) | `bitops` | [Validated bit positions and single-bit masks for 64-bit words](specs/002-bit-operations.md) |
| 003 §2 | `bitops` | [Hamming distance between equal-length byte strings](specs/003-hamming-distance.md) |

**Breaking change** — `qgenesis_crypto::math` is now private. Downstream code
must remove imports of this module. There is no public replacement. See
[ADR 0002](docs/adr/0002-internal-modules.md) for the public API policy.

## Roadmap

The next two chapters cover [FIPS 202](https://csrc.nist.gov/pubs/fips/202/final).
Both are at the design stage.

1. [Chapter 004](specs/004-keccak-f1600.md) specifies the `Keccak-f[1600]`
   permutation, state layout, and round-by-round verification.
2. [Chapter 005](specs/005-sha3-shake.md) builds on that permutation to define
   byte-oriented SHA-3 and SHAKE interfaces, padding, and output handling.

Later work includes lattice arithmetic, [ML-KEM](https://csrc.nist.gov/pubs/fips/203/final),
[ML-DSA](https://csrc.nist.gov/pubs/fips/204/final), and
[SLH-DSA](https://csrc.nist.gov/pubs/fips/205/final). Operations that handle secrets
require their own threat models and verification under
[ADR 0004](docs/adr/0004-secret-handling.md).

## Repository layout

| Path | Purpose |
| --- | --- |
| [`src/`](src/) | One library crate with private modules, no heap allocation, and no I/O or FFI |
| [`specs/`](specs/) | Input domains, failure behavior, resource bounds, and acceptance criteria |
| [`tests/internal/`](tests/internal/) | Tests of the same private implementations used in normal builds |
| [`tests/vectors/`](tests/vectors/README.md) | Frozen reference data, provenance, and checksums |
| [`xtask/`](xtask/) | Separate Rust workspace for verification tools, with its own lockfile |
| [`docs/adr/`](docs/adr/) | Architecture decisions and criteria for changing the workspace |

The [differential tests](tests/internal/differential.rs) check both the core
and independent Rust calculations against 7,028 arithmetic cases and 64 masks.
Verification never regenerates expected values from the implementation under test.

## Full verification

The full workflow targets **Linux x86_64**. In addition to rustup and a linker,
install Git, curl, tar, gzip, and sha256sum. Run these commands from the repository root.

```sh
cargo xtask bootstrap
cargo xtask verify
cargo xtask audit
```

| Command | What it does |
| --- | --- |
| `cargo xtask bootstrap` | Fetches locked tooling dependencies, verifies pinned archives, and installs cargo-nextest and cargo-deny under `target/tools/`. Requires network access. Repeat after `cargo clean`. |
| `cargo xtask fast` | Checks all core targets and features during development. |
| `cargo xtask policy` | Checks workspace rules, vector digests, negative tests for the gates, and dependency bans, licenses, and sources. |
| `cargo xtask verify` | Runs policy checks, formatting, Clippy, debug and release tests, documentation builds, and visibility doctests. Runs offline after bootstrap. |
| `cargo xtask audit` | Updates RustSec advisories online, checks both workspaces, and records the advisory database revision. |

The [CI workflow](.github/workflows/verify.yml) runs verification and audit on
pull requests and pushes to `main`. Passing these checks does not establish
constant-time behavior, certification, or production readiness.

## Contributing

Read the [engineering rules](AGENTS.md) and the relevant specification first.
Add regression tests, register required tests in the
[test inventory](xtask/src/inventory.rs), and describe how expected results
were obtained. Flag changes to specifications, reference data, assertions,
and verification policy for separate review.

See [ADR 0001](docs/adr/0001-workspace.md) for criteria for splitting the
crate and [ADR 0003](docs/adr/0003-rust-verification.md) for the verification
tooling boundary. The author also describes the
[engineering approach](https://chongliujia.github.io/posts/ai-native-high-assurance-rust-engineering/) in Chinese.

## Security

Report vulnerabilities privately to the maintainer using synthetic examples.
Keep real credentials and key material out of issues, logs, and reports.
See [SECURITY.md](SECURITY.md) for the threat model and release requirements.

## License

[MIT](LICENSE) © 2026 Chongliu Jia
