//! QGenesis Crypto reserves its public API for reviewed cryptographic primitives.
//!
//! There are currently no public primitives. Internal operations accept only
//! non-sensitive data and have no constant-time guarantee.
//!
//! The implementation modules are private to the library.
//!
//! ```compile_fail,E0603
//! use qgenesis_crypto::math;
//! ```
//!
//! ```compile_fail,E0603
//! use qgenesis_crypto::bitops;
//! ```
//!
//! ```compile_fail,E0603
//! use qgenesis_crypto::hash;
//! ```
//!
//! ```compile_fail,E0603
//! use qgenesis_crypto::sha3::sha3_256;
//! ```
//!
//! ```compile_fail,E0603
//! use qgenesis_crypto::poly;
//! ```
//!
//! ```compile_fail,E0603
//! use qgenesis_crypto::slh;
//! ```
//!
//! ```compile_fail,E0603
//! use qgenesis_crypto::verification;
//! ```
//!
//! ```compile_fail,E0603
//! use qgenesis_crypto::requests;
//! ```

#![no_std]
#![forbid(unsafe_code)]

mod bitops;
mod hash;
mod math;
mod poly;
mod requests;
mod slh;
mod verification;

pub(crate) use hash::sha3;

// Pin the M01 and M02 signatures until the first primitive consumes them.
const _: fn(u64, u64, u64) -> Option<u64> = math::checked_mod_add;
const _: fn(i64, i64) -> Option<i64> = math::mod_norm;

// Chapter 003 measures distances between non-sensitive byte strings.
const _: fn(&[u8], &[u8]) -> Option<u32> = bitops::hamming;

#[cfg(test)]
#[path = "../tests/internal/mod.rs"]
mod tests;
