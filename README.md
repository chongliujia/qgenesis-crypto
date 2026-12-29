<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/brand/v3/mark-on-dark.svg">
    <img src="docs/brand/v3/mark-on-light.svg" width="240" height="160" alt="QGenesis Crypto logo — QG with a lattice and an orbit">
  </picture>
</p>

<h1 align="center">QGenesis Crypto</h1>

QGenesis Crypto is a Rust library in early development for post-quantum key
encapsulation and digital signatures. Its `no_std` core uses Rust 2024, has no
third-party dependencies, and forbids unsafe code.

> [!WARNING]
> Use only non-sensitive test data. The library has no public API and has
> not undergone independent security review. Do not use it in production.

## Implementation articles (in Chinese)

- [Chapter 001 · Modern cryptography and the quantum threat](https://chongliujia.github.io/posts/qgenesis-crypto-chapter-001/)
- [Chapter 002 · Binary numbers, bitwise operations, and Boolean algebra](https://chongliujia.github.io/posts/qgenesis-crypto-chapter-002/)
- [Chapter 003 · Cryptographic hashes and the sponge construction](https://chongliujia.github.io/posts/qgenesis-crypto-chapter-003/)
- [Chapter 004 · The 200-byte state and 24 rounds of `Keccak-f[1600]`](https://chongliujia.github.io/posts/qgenesis-crypto-chapter-004/)

## Getting started

Install [rustup](https://rustup.rs/) and a system linker. From the repository
root, run the core tests with the [pinned Rust toolchain](rust-toolchain.toml).

```sh
rustup show active-toolchain
cargo test --frozen
```

## Roadmap

The next milestone is [SHA-3 and SHAKE](specs/005-sha3-shake.md). After
independent review, SHA3-256 is the first candidate for a public Rust API
and bindings for C, Python, and Go. Longer-term goals include ML-KEM,
ML-DSA, and SLH-DSA.

## Verification

Full verification targets **Linux x86_64** and requires Git, curl, tar, gzip,
and sha256sum in addition to the Rust toolchain and linker.

```sh
cargo xtask bootstrap
cargo xtask verify
cargo xtask audit
```

`bootstrap` downloads and verifies pinned tools. `verify` runs offline and
checks repository policy, [reference vectors](tests/vectors/README.md),
formatting, Clippy, debug and release tests, and documentation.
`audit` updates RustSec advisories and checks both workspaces online.

## Contributing

Read the [engineering rules](AGENTS.md), [specifications](specs/), and
[architecture decisions](docs/adr/) before making changes. Run
`cargo xtask fast` during development and register required tests in the
[test inventory](xtask/src/inventory.rs).

If you previously imported `qgenesis_crypto::math`, remove that import.
The module is now [private](docs/adr/0002-internal-modules.md) and has no
public replacement.

## Security

Report vulnerabilities privately using synthetic examples. Keep keys and
credentials out of reports. See the [security policy](SECURITY.md) for the
threat model and release requirements.

## License

[MIT](LICENSE) © 2026 Chongliu Jia
