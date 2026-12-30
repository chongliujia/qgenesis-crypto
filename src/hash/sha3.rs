//! FIPS 202 §6.1. Fixed digests of non-sensitive byte strings, including empty input.

use super::sponge::Instance;

pub(super) fn sha3_224(message: &[u8]) -> [u8; 28] {
    let mut digest = [0; 28];
    Instance::Sha3_224.write(message, &mut digest);
    digest
}

pub(crate) fn sha3_256(message: &[u8]) -> [u8; 32] {
    let mut digest = [0; 32];
    Instance::Sha3_256.write(message, &mut digest);
    digest
}

pub(super) fn sha3_384(message: &[u8]) -> [u8; 48] {
    let mut digest = [0; 48];
    Instance::Sha3_384.write(message, &mut digest);
    digest
}

pub(super) fn sha3_512(message: &[u8]) -> [u8; 64] {
    let mut digest = [0; 64];
    Instance::Sha3_512.write(message, &mut digest);
    digest
}
