//! A trusted pin binds the exact public SPKI, including its algorithm.
//! The application authenticates each pin and maintains the slot's history.

use super::{Error, Key, KeySlot, Scheme};
use crate::sha3::sha3_256;
use core::ops::Range;

pub(crate) struct Pin {
    pub(crate) generation: u64,
    pub(crate) valid: Range<u64>,
    pub(crate) digest: [u8; 32],
}

impl Pin {
    fn bind(self, scheme: Scheme, der: &[u8]) -> Result<Key<'_>, Error> {
        // Strict decoding bounds the hash input to a single SPKI (at most 2614 bytes).
        let bytes = scheme.decode_spki(der).ok_or(Error::PublicKey)?;
        if sha3_256(der) != self.digest {
            return Err(Error::PublicKey);
        }
        Ok(Key {
            generation: self.generation,
            valid: self.valid,
            bytes,
        })
    }
}

type History = [Option<[u8; 32]>; 8];

impl<'a> KeySlot<'a> {
    pub(crate) fn from_spki(
        scheme: Scheme,
        purpose: &'a [u8],
        pin: Pin,
        der: &'a [u8],
    ) -> Result<Self, Error> {
        Self::new(scheme, purpose, pin.bind(scheme, der)?)
    }

    pub(crate) fn rotate_spki(
        &mut self,
        now: u64,
        expected_generation: u64,
        pin: Pin,
        der: &'a [u8],
        retired: &mut History,
    ) -> Result<(), Error> {
        // Failed imports still advance trusted time. K40.2 permits reobserving now.
        self.observe(now)?;
        let next = pin.bind(self.scheme, der)?;
        self.rotate_recording(now, expected_generation, next, retired)
    }
}

type Slot = KeySlot<'static>;
type Import = fn(Scheme, &'static [u8], Pin, &'static [u8]) -> Result<Slot, Error>;
type Rotate = fn(&mut Slot, u64, u64, Pin, &'static [u8], &mut History) -> Result<(), Error>;
const _: Import = Slot::from_spki;
const _: Rotate = Slot::rotate_spki;

#[cfg(test)]
#[path = "../../tests/internal/pinned_verifier.rs"]
pub(crate) mod tests;
