//! Strict DER for public, pure-mode verification keys (RFC 9881 and RFC 9909).

use super::Scheme;
use crate::poly::MlDsa::{Dsa44, Dsa65, Dsa87};
use crate::slh::Shape::{F128, F192, F256, S128, S192, S256};
use crate::slh::SlhDsa::{Sha2, Shake};

enum Prefix {
    Ml([u8; 22]),
    Slh([u8; 18]),
}

impl Prefix {
    fn bytes(&self) -> &[u8] {
        match self {
            Self::Ml(bytes) => bytes,
            Self::Slh(bytes) => bytes,
        }
    }
}

impl Scheme {
    // RFC 9881 sections 2 and 4, including the 2592-byte correction in EID 8699.
    // RFC 9909 sections 3 and 5. The pure OIDs end at 31.
    fn spki_layout(self) -> (usize, Prefix) {
        match self {
            Self::Ml(set) => {
                let (oid, len): (u8, u16) = match set {
                    Dsa44 => (17, 1312),
                    Dsa65 => (18, 1952),
                    Dsa87 => (19, 2592),
                };
                // Both lengths are in 1313..=2610. The outer length counts
                // the AlgorithmIdentifier (13), BIT STRING header (4) and unused bits (1).
                let [a, b] = (len + 18).to_be_bytes();
                let [c, d] = (len + 1).to_be_bytes();
                let prefix = Prefix::Ml([
                    0x30, 0x82, a, b, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03,
                    0x04, 0x03, oid, 0x03, 0x82, c, d, 0,
                ]);
                (usize::from(len), prefix)
            }
            Self::Slh(set) => {
                let (base, shape) = match set {
                    Sha2(shape) => (20, shape),
                    Shake(shape) => (26, shape),
                };
                let (offset, len): (u8, u8) = match shape {
                    S128 => (0, 32),
                    F128 => (1, 32),
                    S192 => (2, 48),
                    F192 => (3, 48),
                    S256 => (4, 64),
                    F256 => (5, 64),
                };
                // Even the largest length (64 + 13 + 2 + 1) uses short form.
                let (outer, oid, inner) = (len + 16, base + offset, len + 1);
                let prefix = Prefix::Slh([
                    0x30, outer, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04,
                    0x03, oid, 0x03, inner, 0,
                ]);
                (usize::from(len), prefix)
            }
        }
    }

    fn check_raw(self, raw: &[u8]) -> Option<()> {
        match self {
            Self::Ml(set) => set.decode_public_key(raw).map(|_| ()),
            Self::Slh(set) => set.decode_public_key(raw).map(|_| ()),
        }
    }

    pub(crate) fn spki_len(self) -> usize {
        let (len, prefix) = self.spki_layout();
        len + prefix.bytes().len()
    }

    /// Borrow the raw key under the caller's chosen scheme. This checks syntax only.
    pub(crate) fn decode_spki(self, input: &[u8]) -> Option<&[u8]> {
        let (len, prefix) = self.spki_layout();
        if input.len() != len + prefix.bytes().len() {
            return None;
        }
        let raw = input.strip_prefix(prefix.bytes())?;
        self.check_raw(raw)?;
        Some(raw)
    }

    /// Write exactly one DER value. On failure the entire output remains unchanged.
    pub(crate) fn encode_spki(self, raw: &[u8], out: &mut [u8]) -> Option<()> {
        let (len, prefix) = self.spki_layout();
        let (header, key) = out.split_at_mut_checked(prefix.bytes().len())?;
        if key.len() != len || raw.len() != len {
            return None;
        }
        self.check_raw(raw)?;
        header.copy_from_slice(prefix.bytes());
        key.copy_from_slice(raw);
        Some(())
    }
}

const _: fn(Scheme) -> usize = Scheme::spki_len;
const _: fn(Scheme, &[u8]) -> Option<&[u8]> = Scheme::decode_spki;
const _: fn(Scheme, &[u8], &mut [u8]) -> Option<()> = Scheme::encode_spki;

#[cfg(test)]
#[path = "../../tests/internal/verification_spki.rs"]
mod tests;
