//! Public-only input checks. The caller supplies trusted recipient metadata.
//! No key generation, random byte access, encapsulation or decapsulation.

use super::{Ciphertext, MlKem, SHARED_BYTES, exchange::PreparedKey};
use crate::requests::{KemOperation, Plan};

// Copy only a tag and a shared reference to non-sensitive public bytes.
#[derive(Clone, Copy)]
pub(crate) enum KeyInput<'a> {
    Raw(&'a [u8]),
    Spki(&'a [u8]),
}

#[derive(Debug, Eq, PartialEq)]
pub(crate) enum Error {
    OutputLength,
    PublicKey,
    Recipient,
    CiphertextLength,
}

impl MlKem {
    pub(crate) fn preflight_generation(self, ek: usize, expanded_dk: usize) -> Result<Plan, Error> {
        let sizes = self.sizes();
        if ek != sizes.ek || expanded_dk != sizes.expanded_dk {
            return Err(Error::OutputLength);
        }
        Ok(Plan::kem(self, KemOperation::Generate))
    }

    pub(crate) fn preflight_encapsulation<'a>(
        self,
        key: KeyInput<'a>,
        expected_hash: &[u8; 32],
        ciphertext: usize,
        shared: usize,
    ) -> Result<(PreparedKey<'a>, Plan), Error> {
        if ciphertext != self.sizes().ciphertext || shared != SHARED_BYTES {
            return Err(Error::OutputLength);
        }
        let prepared = match key {
            KeyInput::Raw(bytes) => self.prepare_encapsulation(bytes),
            KeyInput::Spki(bytes) => self.prepare_spki(bytes),
        }
        .ok_or(Error::PublicKey)?;
        // The digest must come from an independently trusted record. Both
        // values are public. This checks identity of key bytes, not ownership.
        if prepared.hash() != expected_hash {
            return Err(Error::Recipient);
        }
        Ok((prepared, Plan::kem(self, KemOperation::Encapsulate)))
    }

    pub(crate) fn preflight_decapsulation(
        self,
        ciphertext: &[u8],
        shared: usize,
    ) -> Result<(Ciphertext<'_>, Plan), Error> {
        if shared != SHARED_BYTES {
            return Err(Error::OutputLength);
        }
        let view = self
            .decode_ciphertext(ciphertext)
            .ok_or(Error::CiphertextLength)?;
        Ok((view, Plan::kem(self, KemOperation::Decapsulate)))
    }
}

const _: fn(&'static [u8]) -> KeyInput<'static> = KeyInput::Raw;
const _: fn(&'static [u8]) -> KeyInput<'static> = KeyInput::Spki;
const _: fn(MlKem, usize, usize) -> Result<Plan, Error> = MlKem::preflight_generation;
type Outbound = for<'a> fn(
    MlKem,
    KeyInput<'a>,
    &[u8; 32],
    usize,
    usize,
) -> Result<(PreparedKey<'a>, Plan), Error>;
const _: Outbound = MlKem::preflight_encapsulation;
type Inbound = fn(MlKem, &[u8], usize) -> Result<(Ciphertext<'_>, Plan), Error>;
const _: Inbound = MlKem::preflight_decapsulation;

#[cfg(test)]
#[path = "../../../tests/internal/mlkem_preflight.rs"]
mod tests;

#[cfg(test)]
#[path = "../../../tests/internal/mlkem_recipient.rs"]
mod recipient;
