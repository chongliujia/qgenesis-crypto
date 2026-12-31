//! Standalone Rust test crate. Only the library import differs from internal replay.

#![forbid(unsafe_code)]

use qgenesis_crypto::sha3;

#[path = "../internal/sha3_interop.rs"]
mod contract;
#[path = "../support/hex.rs"]
mod tests;
