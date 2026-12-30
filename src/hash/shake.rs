//! FIPS 202 §6.2. Each call starts a fresh output stream for non-sensitive data.
//! Both slices may be empty. All requested output bytes are written in place.

use super::sponge::Instance;

pub(super) fn shake128(message: &[u8], output: &mut [u8]) {
    Instance::Shake128.write(message, output);
}

pub(super) fn shake256(message: &[u8], output: &mut [u8]) {
    Instance::Shake256.write(message, output);
}
