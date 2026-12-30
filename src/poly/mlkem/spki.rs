//! Strict DER SubjectPublicKeyInfo for the three RFC 9935 public-key types.

use super::{MlKem, exchange::PreparedKey};

const PREFIX: usize = 22;

impl MlKem {
    pub(super) fn spki_prefix(self) -> Option<[u8; PREFIX]> {
        let oid = match self {
            Self::Kem512 => 1,
            Self::Kem768 => 2,
            Self::Kem1024 => 3,
        };
        let len = self.sizes().ek;
        // Both lengths are in 801..=1586, so exactly two length octets.
        // The outer content includes the 13-byte AlgorithmIdentifier, the
        // 4-byte BIT STRING header and one zero unused-bits octet.
        let [a, b] = u16::try_from(len + 18).ok()?.to_be_bytes();
        let [c, d] = u16::try_from(len + 1).ok()?.to_be_bytes();
        Some([
            0x30, 0x82, a, b, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04,
            0x04, oid, 0x03, 0x82, c, d, 0,
        ])
    }

    pub(crate) fn prepare_spki(self, input: &[u8]) -> Option<PreparedKey<'_>> {
        if input.len() != PREFIX + self.sizes().ek {
            return None;
        }
        let (prefix, ek) = input.split_first_chunk::<PREFIX>()?;
        if prefix != &self.spki_prefix()? {
            return None;
        }
        // Validate the original 12-bit fields and hash only the raw key.
        self.prepare_encapsulation(ek)
    }
}

const _: fn(MlKem, &[u8]) -> Option<PreparedKey<'_>> = MlKem::prepare_spki;
const _: fn(&PreparedKey<'static>, &mut [u8]) -> Option<()> = PreparedKey::encode_spki;

#[cfg(test)]
#[path = "../../../tests/internal/mlkem_spki.rs"]
mod tests;
