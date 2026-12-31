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
| SHA-3 and SHAKE | `Keccak-f[1600]`, [incremental SHA-3](specs/077-incremental-sha3.md) at all four digest sizes, and streaming SHAKE128 and SHAKE256 |
| ML-KEM | Raw and [DER public keys](specs/047-mlkem-spki.md), recipient key checks, matrix expansion, and ciphertext encoding and decoding for ML-KEM-512, 768, and 1024 |
| [Offline recipients](specs/052-mlkem-directory.md) | Bind public keys to recipients and purposes, enforce freshness and revocation, verify [signed updates](specs/056-signed-updates.md), and [restore paired states](specs/064-paired-recovery.md) |
| ML-DSA | One-shot and [streaming verification](specs/078-streaming-mldsa.md) for pure ML-DSA-44, 65, and 87 |
| SLH-DSA | One-shot and [streaming verification](specs/079-streaming-slh.md) for all 12 pure SHA2 and SHAKE parameter sets |
| [Verification keys](specs/040-verification-keys.md) | Import and export [DER public keys](specs/069-verification-spki.md), check [pinned keys](specs/071-pinned-verifier.md), and enforce context, validity, and key status |
| [Signer records](specs/089-verifier-registry.md) | Track the signer's identity, key generation, and management revision. [Restore](specs/090-verifier-checkpoint.md) revocation state, the clock floor, and up to eight retired key fingerprints |
| [Signatures after the message](specs/103-attached-signature.md) | Receive public messages and trailing signatures in arbitrary chunks using caller-provided memory. Check the signer again before returning a receipt |
| [Verification receipts](specs/093-verifier-receipt.md) | Bind a public message and signature to the signer record at acceptance. Recheck a historical signature without changing the current key or clock |
| [Receipt archives](specs/097-receipt-archive.md) | Calculate the exact input size for up to 16 records. Check all receipt digests and signatures before returning any messages |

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

### Replay signed samples offline

The following checks use the internal Rust verifier. They need a linker,
the pinned Rust toolchain, a SHA-256 utility and the locked development
dependencies. Fetch those dependencies once before disconnecting.

```sh
cargo fetch --locked --manifest-path xtask/Cargo.toml
```

In Bash or Zsh, run the complete check or feed either sample through a pipe.

```sh
set -eo pipefail
export CARGO_NET_OFFLINE=true
cargo xtask offline
cargo xtask transfer send | cargo xtask offline transfer
cargo xtask document send | cargo xtask offline document
```

The last two commands print the following results after verification.

```text
frames=5 applied=3 duplicates=2 state=[0, 2300, 10]
bytes=1048583 sha3-256=d9542bce32262862324917319f770b27586806d3a7260cfd2a351576182070c6
```

Each receiver builds a fresh optimized test executable. It accepts only the
[fixed five transfers](specs/101-offline-transfers.md) or the
[synthetic file](specs/102-offline-document.md) with its preinstalled
detached signature. Close the writer to signal EOF. A truncated stream,
an extra byte or a bad signature fails the command. The samples use
public data, in-memory state and fixed keys. They require no OpenSSL,
Python, Go or network connection. The separate `transfer receive` and
`document receive` commands use
OpenSSL for comparison.

### Verify one frame at a time

The [incremental receiver](specs/104-fragmented-transfers.md) handles the
same five transfers with one 3,423-byte payload workspace, a 4-byte header
and a 1,024-byte read buffer. These sizes exclude the test fixtures, ledger,
verification state and stack. The receiver validates each frame before
reading the next header. It waits for EOF before reporting success.

```sh
set -eo pipefail
export CARGO_NET_OFFLINE=true
cargo xtask transfer send | cargo xtask offline stream
```

Both receivers verify retries before returning a previous receipt.
`offline transfer` checks the total length first. `offline stream` stops on
the first invalid frame, even when the stream also has trailing bytes.
The [local TLS experiment](docs/labs/secure-channel.md) feeds decrypted
bytes from OpenSSL into the incremental receiver. The core has no sockets
and makes no assumptions about TCP segment boundaries.

### Get a receipt before the sender closes the stream

The [two-batch experiment](specs/106-transfer-session.md) uses the same five
signed frames. The sender can wait for the first receipt after 6,854 bytes
before sending the remaining 10,281 bytes. The receiver checks each batch
against a temporary ledger and commits it in memory only after every frame
passes. The [input buffer](specs/105-attached-prefix.md) can hold the end of
one signature and the beginning of another frame.

```sh
set -eo pipefail
export CARGO_NET_OFFLINE=true
cargo xtask session
cargo xtask transfer send | cargo xtask session receive
```

```text
QG106 A applied=2 duplicates=0 state=[500, 1800, 9]
QG106 B applied=1 duplicates=2 state=[0, 2300, 10]
```

The session ends after the second batch without checking for trailing data.
Use `offline stream` for whole-file validation. The first line can appear
even if the second batch fails. Check both lines and the exit status.
To check recovery across processes, use the same input and receipts with
the [file-backed receiver](specs/108-durable-session.md).

```sh
set -eo pipefail
export CARGO_NET_OFFLINE=true
cargo xtask transfer send | cargo xtask session durable
cargo xtask transfer recover
```

A writer saves the signed frames and verifier checkpoint. A fresh process
[replays the selected journal](specs/107-session-journal.md) before each
receipt goes out. The recovery tests stop writers on either side of the
commit and check that a retry cannot charge the account twice.

Both modes start a fresh test ledger per command. The file-backed mode
uses a private temporary directory and removes it on normal exit. It
requires local file locks and permission to launch subprocesses. The
[two-way TLS example](docs/labs/secure-channel.md) works with either mode.
If input ends early, [the error](specs/110-session-length.md) identifies
the batch and the number of bytes read. Resend the entire failed batch.

### Reopen a test ledger after the command exits

The [journal experiment](specs/109-command-journal.md) keeps the same
two signed batches in a directory you own. Use a local Unix filesystem
and a new absolute path outside the repository. Each submission reads
one batch and requires EOF. This example discards the second receipt
to simulate a lost reply.

```sh
set -eo pipefail
export CARGO_NET_OFFLINE=true
umask 077
book="$(mktemp -d)/ledger"
printf 'Ledger directory %s\n' "$book"
cargo xtask journal init "$book"
cargo xtask journal sample-a | cargo xtask journal a "$book" empty
cargo xtask journal sample-b | cargo xtask journal b "$book" a > /dev/null
cargo xtask journal status "$book" a
cargo xtask journal sample-b | cargo xtask journal b "$book" b
```

The last two commands should print these three lines.

```text
QG109 last=b state=[0, 2300, 10]
QG109 retry
QG106 B applied=1 duplicates=2 state=[0, 2300, 10]
```

The final argument is the latest batch you independently confirmed.
Keep this value outside the ledger and advance it from `empty` to `a`
to `b`. A ledger older than that value is rejected. Restoring both the
directory and the external value to an older version defeats this check.
The retry returns the original receipt. It adds no further debit.
Only the fixed public samples and test clock are supported. The example
leaves the test directory in place.

### Check recipient keys and signed transfers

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

The [recipient](specs/055-mlkem-snapshot.md) and
[administrator](specs/063-administrator-snapshot.md) have separate clocks
and revocation histories. Paired recovery checks both snapshots against
one 64-byte commit record. The caller provisions the administrator, supplies
trusted time, and protects the latest record against rollback.

The storage tests exercise [threads](specs/058-offline-commit.md),
[process termination](specs/061-process-recovery.md), and
[competing writers](specs/062-process-writers.md) using temporary files.
They require a writable temporary directory, local file locks, and permission
to launch the test executable. The core provides no storage backend.

To follow a [signed transaction](specs/042-verified-transfer.md), start with
the frozen signatures, check the key policy, then run the account tests.
Two different keys signed the same 114 bytes. After rotation, the second
signature verifies, but the account has already consumed sequence number 7.

```sh
cargo test --frozen --lib tests::transfer_signatures
cargo test --frozen --lib verification::
cargo test --frozen --lib tests::verified_transfer
```

The [recovery tests](specs/072-transfer-recovery.md) interrupt a writer
before and after it replaces a temporary ledger. A competing process must
acquire the lock, reload the ledger, and verify the signature before it
can apply the transfer or return the existing receipt. Run all 20
recovery checks offline with `cargo xtask transfer recover`.

The [three-payment example](specs/094-rotated-ledger.md) changes keys
after the first payment. A retry signed by the new key returns the first
payment's original balances. After revocation, the verifier can still
recheck all three records, but it rejects new requests, including retries.

```sh
cargo test --frozen --lib tests::rotated_ledger
cargo test --frozen --lib tests::ledger_restart
```

The [writer restart test](specs/095-ledger-restart.md) keeps a trusted
parent process alive. The [coordinator restart tests](specs/098-ledger-coordinator.md)
also stop the process that selects the committed version. Its replacement
reads a small record from a trusted directory under an exclusive lock.
[Competing writers](specs/099-ledger-writers.md) reload the selected
history and signer record after acquiring the lock. The tests assume
independent protection against rollback of the trusted directory. They
cover process termination on a local filesystem. Power loss and
distributed storage remain outside their scope.

### Verify a file in chunks

The [detached signature tests](specs/080-document-verification.md) read
synthetic files in small chunks. They check the byte count, verify the
signature over the original bytes, and recheck the key after the last
chunk. A key rotated or revoked during the read cannot authorize the file.
The tests use public fixtures and run offline without OpenSSL.

```sh
cargo test --frozen --lib verification::document::
cargo test --frozen --lib verification::registry::
cargo xtask document recover
```

The recovery check writes a private candidate, [reads it back](specs/081-document-readback.md),
and checks authorization again before making it visible. It interrupts
[competing processes](specs/083-document-store.md) on both sides of the
commit point. Recovery verifies the committed file again. This checks
process exit on a local file system with locks and hard links. Power loss
and storage rollback are outside the test.

The [signer registry](specs/091-verifier-document.md) also tracks changes
while a file is in transit. Suspending and then resuming the same key
invalidates an earlier verification attempt. The [restart test](specs/092-verifier-restart.md)
reopens the signer's record in a separate process and checks it against
the latest digest supplied by the parent. The application must protect
that digest and the trusted key configuration independently of the file.

To send the fixed public sample through a [bounded pipe](specs/084-document-pipe.md),
use OpenSSL 3.5+ with ML-DSA enabled. The receiver already has
the pinned public key and detached signature. It prints the byte count
and SHA3-256 digest only after verification.

```sh
cargo xtask document roundtrip
```

This command connects the sender and receiver, monitors both processes
for up to 30 seconds, and checks the complete report before printing it.
To run the endpoints separately, redirect `cargo xtask document send`
to a file and pass it to `cargo xtask document receive` on standard input.

The pipe carries plaintext. The [local TLS example](docs/labs/document-channel.md)
adds an encrypted connection using separate OpenSSL processes and checks
the file signature after transport.

To cross-check the [five fixtures](tests/vectors/document-signatures.md)
with a local OpenSSL installation, run `cargo xtask document-interop`.
The full set passed with OpenSSL 4.1.0. OpenSSL 3.5.9 failed to process
the empty file in this check. The command reports that error and exits
without counting it as a rejected signature.

### Replay a signed transaction stream

With OpenSSL 3.5+ and ML-DSA enabled, run the following commands from
the repository root. Set `OPENSSL_DIR` to the installation prefix if needed.

```sh
cargo xtask transfer corpus
cargo xtask transfer send | cargo xtask transfer receive
```

The [five frames](specs/073-signed-stream.md) carry three transfers and
two retries. The receiver verifies every signature with OpenSSL using
a pinned key. It waits for the final end of input before reporting
`frames=5 applied=3 duplicates=2 state=[0, 2300, 10]`. Each retry returns
the [original receipt](specs/075-transfer-history.md). This command
starts with a fresh synthetic ledger on every run.

The pipe carries public test data in the clear. The
[loopback TLS lab](docs/labs/secure-channel.md) sends the same stream
over TLS 1.3 and checks that a missing final byte prevents acceptance.
To exercise the Rust verifier offline, run
`cargo test --frozen --lib tests::transfer_history_cases`.

### Check resources before an operation

The [request planner](specs/043-request-plan.md) checks the order, sizes,
and declared strength of randomness requests. It checks [source state and
budgets](specs/066-source-readiness.md) before reserving a complete operation.
Its [lifecycle tests](specs/044-marker-lifecycle.md)
use public counters and boolean markers to exercise partial writes and
cleanup. They do not generate random bytes or establish secure erasure.

```sh
cargo test --frozen --lib tests::request_lifecycle
cargo test --frozen --lib requests::readiness
```

The [ML-KEM workspace plan](specs/067-mlkem-workspace.md) checks declared
alignment and capacity for all three parameter sets. The optional
[public input cache](specs/068-mlkem-public-inputs.md) holds the decoded
public vector and transposed matrix in caller-owned storage. Its borrowed
view keeps the recipient registration and key tied to the same check.
These tests use public data and request counts only.

```sh
cargo test --frozen --lib poly::mlkem::workspace
cargo test --frozen --lib poly::mlkem::exchange::public
```

## Development tools

The separate [xtask workspace](xtask/) has its own lockfile. The first run
may need network access to fetch its dependencies. The commands below
run on macOS and Linux.

| Command | Purpose |
| --- | --- |
| `cargo xtask fast` | Check all core targets |
| `cargo xtask offline` | Compare the batch and incremental readers on 10 transfer streams and a combined fault. Check 4 files and all 15 verification parameter sets |
| `cargo xtask session` | Check two batches and five failure cases in both in-memory and file-backed modes, also included in `offline` |
| `cargo xtask journal` | Check persistent batches, retry receipts, a caller-supplied minimum and damaged records in an isolated test directory |
| `cargo xtask rust-api` | Build an external Rust caller, check private imports, and replay 241 SHA3-256 cases inside the library |
| `cargo xtask abi` | Model C buffer lengths, null pointers, and overlapping ranges using integer offsets |
| `cargo xtask interop` | Check the Rust implementation and three external SHA3-256 references against 241 known answers each |
| `cargo xtask kem-interop` | Check three ML-KEM public keys, DER encodings, key digests, and 29 matrix inputs against frozen samples |
| `cargo xtask signature-interop` | Check 30 public keys and signatures with OpenSSL and reject 90 incorrect combinations of signer, message, or context |
| `cargo xtask document-interop` | Verify four signatures on a 1,048,583-byte file and one on an empty file in Rust and OpenSSL, then reject ten changes to the content or context |
| `cargo xtask document recover` | Exercise [bounded I/O](specs/082-bounded-file-io.md), file readback, process recovery, and key policy with the internal Rust verifier |
| `cargo xtask transfer recover` | Check retries across key rotation, damaged files, coordinator restarts and competing writers |
| `cargo xtask transfer corpus` | Replay [seven signed transactions](specs/074-transfer-corpus.md) in Rust and OpenSSL, including four that fail account checks in the test sequence |
| `cargo xtask transfer receipts` | [Cross-check three receipts](specs/096-receipt-interop.md) across a key change with OpenSSL 3.5+ and verify the final revocation record |
| `cargo xtask transfer-interop` | Check [Rust, Python and Go streams](specs/076-stream-interop.md) across nine writer and reader combinations. Replay the actual bytes and eight malformed inputs with both Rust and OpenSSL verification |
| `cargo xtask evidence` | Write a local JSON report with source, toolchain, vector, and release-build artifact details to stdout |
| `cargo xtask review` | Write a deterministic manifest of the source, tests, specifications, vectors, and review rules |
| `cargo xtask review check` | Compare a manifest on stdin with the local files and exit with an error on any difference |
| `cargo xtask review changes` | List [changes by file and category](specs/060-review-changes.md) since a baseline manifest on stdin |

The [Rust caller check](specs/065-rust-consumer.md) builds a fresh release
library. A small control program must link and run. The compiler must then
reject each private import at the expected location. The SHA3-256 tests
run inside the crate and cover eight starting offsets per message. No
public Rust entry point is available.

The optional [reference checks](specs/028-reference-replay.md) use a C11
compiler with OpenSSL 3 development files, Python 3.8+, and Go 1.25+.
Set `OPENSSL_DIR` to the OpenSSL installation prefix if needed. To run
just one check, append `rust`, `c`, `python`, or `go` to `cargo xtask interop`.
The external programs call OpenSSL or their standard libraries.
QGenesis does not ship language bindings.

The optional [ML-KEM](specs/050-kem-interop.md) and
[signature](specs/070-signature-interop.md) checks use an OpenSSL 3.5+
executable with the corresponding algorithms enabled. Set `OPENSSL_DIR`
to its installation prefix if the default `openssl` is older. Both
commands use frozen public fixtures and require no private keys.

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
formatting, Clippy, debug and release tests, documentation, and offline
sample replay including the verification memory checks. It finishes
by generating the local build report described below. `audit`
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

### Reproduce a build

Use a trusted, unchanged checkout. Fetch the locked tool dependencies once
if you did not run `bootstrap`. Save the reports outside the checkout.

```sh
cargo fetch --locked --manifest-path xtask/Cargo.toml
out=$(mktemp -d)
export CARGO_NET_OFFLINE=true
cargo xtask sbom core > "$out/core.cdx.json"
cargo xtask sbom tools > "$out/tools.cdx.json"
cargo xtask candidate > "$out/candidate.json"
cargo xtask candidate check < "$out/candidate.json"
```

The [CycloneDX inventories](specs/085-cargo-sbom.md) describe the complete
Cargo dependency graphs for the library and its development tools separately.
The [candidate report](specs/088-candidate.md) binds their digests and the
review manifest to [two isolated builds](specs/086-reproducible-build.md).
The last command repeats both builds on the same host target and compares
the entire report. Reports are unsigned and convey no release approval.

### Check a 32-bit target

The optional [portability check](specs/087-portable-core.md) requires
Node.js with WASI Preview 1 support. Install both Rust targets before
working offline.

```sh
rustup target add thumbv7em-none-eabi wasm32-wasip1
cargo xtask portable
```

This compares two bare-metal ARM builds, runs the full core suite on a
64-bit host, and repeats portable tests on 32-bit WebAssembly. The ARM
check only builds the library.

### Check verification memory use

Run `cargo xtask stack` to build a fresh optimized test executable and
exercise all 15 signature parameter sets. Each worker requests a 512 KiB
stack. The [JSON report](specs/100-verification-stack.md) records that
request, the sizes of three Rust state objects, and the verification
results. The OS may allocate more space. Peak stack use is unmeasured
and appears as `null`.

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
