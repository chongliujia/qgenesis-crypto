//! Internal hash components for non-sensitive inputs.

mod keccak;
pub(crate) mod sha3;
mod shake;
mod sponge;

pub(crate) use sponge::{Absorber, Reader};

// Keep the fixed entry points type-checked until they have library callers.
const _: fn(&[u8]) -> [u8; 28] = sha3::sha3_224;
const _: fn(&[u8]) -> [u8; 48] = sha3::sha3_384;
const _: fn(&[u8]) -> [u8; 64] = sha3::sha3_512;
const _: fn(&[u8], &mut [u8]) = shake::shake128;
const _: fn(&[u8], &mut [u8]) = shake::shake256;

#[cfg(test)]
#[path = "../tests/internal/fips202.rs"]
mod fips202_tests;

#[cfg(test)]
#[path = "../tests/internal/sha3_interop.rs"]
mod interop_tests;
