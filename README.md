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
| ML-KEM | Raw and [DER public keys](specs/047-mlkem-spki.md), recipient key checks, matrix expansion, and ciphertext encoding and decoding for ML-KEM-512, 768, and 1024 |
| [Offline recipients](specs/052-mlkem-directory.md) | Bind a key digest to a recipient, purpose, and parameter set. Check expiry, freshness, [signed updates](specs/056-signed-updates.md), and revocation. |
| ML-DSA | Pure-mode signature verification for ML-DSA-44, 65, and 87 |
| SLH-DSA | Pure-mode signature verification for all 12 SHA2 and SHAKE parameter sets |
| [Verification keys](specs/040-verification-keys.md) | Bind a public key to one parameter set and context, enforce validity windows, and handle suspension, revocation, and rotation in memory |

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

To check ML-KEM public inputs offline, run the following tests. They cover
[30 NIST public keys](tests/vectors/mlkem-check.md), strict DER import and
export, and [recipient selection](specs/051-mlkem-recipient.md) using a
trusted SHA3-256 digest of the raw key. These tests use no private keys.

```sh
cargo test --frozen --lib poly::mlkem
```

The [rotation tests](specs/054-mlkem-delivery.md) replay the same delivery
before and after a key change. A directory entry can go stale while its key
is still valid. Each slot remembers up to eight retired digests and refuses
further rotations when full.

To replay [signed directory updates](tests/vectors/mlkem-updates.md) and
[recovery after interrupted writes](specs/057-offline-sync.md), run

```sh
cargo test --frozen --lib poly::mlkem::recipient
```

Each signed command identifies the exact directory state it can change.
The [administrator tests](specs/059-directory-admin.md) rotate the ML-DSA-65
verification key while keeping the recipient, purpose, parameter set, and
permitted operations fixed.

Restoring a [snapshot](specs/055-mlkem-snapshot.md) requires the latest
trusted digest for that device and recipient. The caller supplies trusted
time, provisions administrators, and protects their history and the digest
against rollback. The [concurrent write tests](specs/058-offline-commit.md)
use temporary files and an in-memory commit record. The core provides no
storage backend.

To follow a [signed transaction](specs/042-verified-transfer.md), start with
the frozen signatures, check the key policy, then run the account tests.
Two different keys signed the same 114 bytes. After rotation, the second
signature verifies, but the account has already consumed sequence number 7.

```sh
cargo test --frozen --lib tests::transfer_signatures
cargo test --frozen --lib verification::tests
cargo test --frozen --lib tests::verified_transfer
```

The tests supply trusted key assignments and time. The ledger exists only
in tests and the host replay tool. It has no persistent or concurrent storage.

The [request planner](specs/043-request-plan.md) checks the order, sizes,
and declared strength of randomness requests. Its [lifecycle tests](specs/044-marker-lifecycle.md)
use public counters and boolean markers to exercise partial writes and
cleanup. They do not generate random bytes or establish secure erasure.

```sh
cargo test --frozen --lib tests::request_lifecycle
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
| `cargo xtask kem-interop` | Compare Rust and OpenSSL with three frozen ML-KEM public keys, DER encodings, and raw key digests |
| `cargo xtask evidence` | Write a local JSON report with source, toolchain, vector, and release-build artifact details to stdout |
| `cargo xtask review` | Write a deterministic manifest of the source, tests, specifications, vectors, and review rules |
| `cargo xtask review check` | Compare a manifest on stdin with the local files and exit with an error on any difference |
| `cargo xtask review changes` | List [changes by file and category](specs/060-review-changes.md) since a baseline manifest on stdin |

The optional [reference checks](specs/028-reference-replay.md) use a C11
compiler with OpenSSL 3 development files, Python 3.8+, and Go 1.25+.
Set `OPENSSL_DIR` to the OpenSSL installation prefix if needed. To run
just one check, append `rust`, `c`, `python`, or `go` to `cargo xtask interop`.
The external programs call OpenSSL or their standard libraries.
QGenesis does not ship language bindings.

The optional [ML-KEM checks](specs/050-kem-interop.md) need an OpenSSL 3.5+
executable with ML-KEM support. Set `OPENSSL_DIR` to its installation prefix
if the default `openssl` is older. Both implementations check public
fixtures independently. This command performs no key exchange.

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

To compare [review inputs](specs/045-review-manifest.md) across machines,
store the manifest outside the repository. On the reviewing machine, run
the last command with a trusted copy of the manifest and the same source
snapshot. A match confirms file equality within the recorded scope.
Reviewers establish provenance and approval separately.

```sh
out=$(mktemp -d)
cargo xtask review > "$out/review.json"
cargo xtask review check < "$out/review.json"
```

## Contributing

Read the [engineering rules](AGENTS.md), [specifications](specs/), and
[architecture decisions](docs/adr/). Add regression tests for changed
behavior and register required tests in the [inventory](xtask/src/inventory.rs).
Keep changes to acceptance criteria separate for review.

## Security

Follow the [security policy](SECURITY.md) to report a vulnerability
privately. Use synthetic examples and omit all secrets. The
[engineering threat model](docs/threat-model.md) describes the assumptions,
test coverage, and release requirements.

## License

[MIT](LICENSE) © 2026 Chongliu Jia
