<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/brand/v3/mark-on-dark.svg">
    <img src="docs/brand/v3/mark-on-light.svg" width="210" height="140" alt="QGenesis Crypto — QG with a lattice and an orbit">
  </picture>
</p>

<h1 align="center">QGenesis Crypto</h1>

QGenesis Crypto is an experimental Rust library for verifying post-quantum
signatures, working with ML-KEM encodings, and computing SHA-3 hashes.
The Rust 2024 core is `no_std`, uses no heap allocation or external
dependencies, and forbids unsafe code.

> [!WARNING]
> Use public test vectors and synthetic data only. The library has no public
> API, constant-time guarantee, or independent security review. Do not use
> it with secrets, real transactions, or production traffic.

## What's implemented

| Component | Internal Rust implementation |
| --- | --- |
| SHA-3 and SHAKE | `Keccak-f[1600]`, all four SHA-3 digest sizes, and streaming SHAKE128 and SHAKE256 |
| ML-KEM | Public key validation, matrix expansion, and ciphertext encoding and decoding for ML-KEM-512, 768, and 1024 |
| ML-DSA | Pure-mode signature verification for ML-DSA-44, 65, and 87 |
| SLH-DSA | Pure-mode signature verification for all 12 SHA2 and SHAKE parameter sets |

Key generation, signing, encapsulation, and decapsulation in the
[experiments](docs/labs/) run in separate OpenSSL processes. The Rust core
does not handle private keys or shared secrets.

## Quick start

Install [rustup](https://rustup.rs/) and a system linker. Run these commands
from the repository root. Rustup uses the [pinned toolchain](rust-toolchain.toml).

```sh
rustup show active-toolchain
cargo test --frozen
```

For [offline builds](docs/labs/offline-build.md), install the pinned toolchain
and its components before disconnecting. `--frozen` keeps Cargo offline,
but rustup may still try to download missing components. The repository
includes all [reference vectors](tests/vectors/README.md).

For a focused example, verify one synthetic transaction with ML-DSA and
SLH-DSA, then check that changing the amount or context invalidates the
signature.

```sh
cargo test --frozen --lib tests::transfer_signatures
```

## Development tools

The separate [xtask workspace](xtask/) has its own lockfile. The first run
may need network access to fetch its dependencies. The commands below
run on macOS and Linux.

| Command | Purpose |
| --- | --- |
| `cargo xtask fast` | Check all core targets |
| `cargo xtask abi` | Model C buffer lengths, null pointers, and overlapping ranges using integer offsets |
| `cargo xtask interop` | Check the Rust implementation and three external SHA3-256 references against 241 known answers each |
| `cargo xtask evidence` | Write a local JSON report with source, toolchain, vector, and release-build artifact details to stdout |

The optional [reference checks](specs/028-reference-replay.md) use a C11
compiler with OpenSSL 3 development files, Python 3.8+, and Go 1.25+.
Set `OPENSSL_DIR` to the OpenSSL installation prefix if needed. To run
just one check, append `rust`, `c`, `python`, or `go` to `cargo xtask interop`.
The external programs call OpenSSL or their standard libraries.
QGenesis does not ship language bindings.

## Verification

The full verification suite targets **Linux x86_64**. It requires Git,
curl, tar, gzip, and sha256sum in addition to the Rust toolchain and linker.

```sh
cargo xtask bootstrap
cargo xtask verify
cargo xtask audit
```

`bootstrap` downloads and verifies the pinned tools. `verify` runs offline
and checks dependency policy, vector checksums, the required test inventory,
formatting, Clippy, debug and release tests, and documentation. `audit`
updates RustSec advisories and checks both workspaces online.

## Contributing

Read the [engineering rules](AGENTS.md), [specifications](specs/), and
[architecture decisions](docs/adr/). Add regression tests for changed
behavior and register required tests in the [inventory](xtask/src/inventory.rs).
Keep changes to acceptance criteria separate for review.

## Security

Report security issues privately using synthetic examples. Never include
keys or credentials. See the [security policy](SECURITY.md) for the threat
model and release requirements.

## License

[MIT](LICENSE) © 2026 Chongliu Jia
